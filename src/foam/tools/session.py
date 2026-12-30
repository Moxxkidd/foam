"""持久 PTY 会话层:session_open / send / read / close / list 五工具。

重型交互工具(msfconsole / ssh / python -i / nc 监听等)的栖息地:

- 每个会话经 pty 启动持久进程,异步读循环持续收集输出,**复用 WP-01 输出层**
  (`tools/output.py`)全量落盘 + 流式 sha256;PTY 只有单流,OutputRecorder
  用 split=False,分流路径/哈希为 None(输出层已支持的情形)。
- LLM 视图默认剥离 ANSI/控制序列;**落盘永远存原文**。
- 内置提示识别正则库(sqlmap [Y/n] 系 / msf6 / password / (yes/no) 等):
  命中时经 session_read 返回结构化 waiting_for_input 事件(提示类型 +
  原文片段 + 处置建议),而不是把 ANSI 原文糊给 LLM。
- 会话数量上限(默认 8);关闭/回收走整进程组 SIGKILL(沿用 WP-01 模式)
  防孤儿;meterpreter 只保证通道可用,语义管理留给后续 WP(排除项)。

schema 形状与 WP-01 同构(provider 中立 {name, description, parameters}
纯 dict + dispatch 单入口),WP-04 直接注册;WP-12 的 msfconsole 场景
依赖本层。tmux/screen 集成按规格不做(不引入外部依赖)。
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import os
import pty
import re
import signal
import struct
import termios
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .execution import ExecutionPaused, ToolExecutor, wait_for_exit
from .output import OutputManifest, OutputRecorder, format_io_error

#: 同时存活的会话上限(含已退出未关闭的:master fd 仍占着,关了才算释放)。
DEFAULT_MAX_SESSIONS = 8
#: aclose 收割等待的总时间上界(秒):与 bash 层同量级;单次 close 的最坏
#: 耗时上界(R03-AC05;上界内未收割的会话如实进 remaining_resources,不粉饰)。
CLOSE_REAP_TIMEOUT_SECONDS = 5.0
#: leader 退出后的 PTY 排空上界;组外后代可能继续持有 slave。
OUTPUT_DRAIN_TIMEOUT_SECONDS = 1.0
#: session_read 单次返回视图的默认原始字节预算。
DEFAULT_READ_BUDGET_BYTES = 16 * 1024
#: 每个会话的内存 ring 上限(传 WP-01 输出层;会话完结即释放)。
DEFAULT_RING_BUFFER_BYTES = 256 * 1024
#: 提示识别只在输出尾部窗口上做(提示一定出现在末尾等待输入处)。
_TAIL_DETECT_BYTES = 2048
#: 等待模式下参与 pattern 匹配的文本上限(取尾部,防超长等待输出撑爆)。
_WAIT_MATCH_BYTES = 64 * 1024
#: 等待模式下累计原始字节的上限保险(超过即提前返回,LLM 可继续分页)。
_WAIT_ACCUM_CAP = 4 * 1024 * 1024
#: 写 pty 遇阻塞时的总重试预算(正常交互输入极小,实际上永不触发)。
_SEND_RETRY_SECONDS = 5.0
#: pty 终端尺寸(传给 TIOCSWINSZ)。
_PTY_ROWS = 36
_PTY_COLS = 120
#: 读循环每块大小。
_READ_CHUNK_BYTES = 64 * 1024
#: session_list 里 command 展示截断长度。
_COMMAND_DISPLAY_LIMIT = 120

# ---------------------------------------------------------------------------
# ANSI / 控制序列清洗(只作用于 LLM 视图;落盘永远是原文)
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(
    rb"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC:ESC ] … BEL 或 ST
    rb"|\x1bP[^\x1b]*\x1b\\"  # DCS:ESC P … ST
    rb"|\x1b\[[0-?]*[ -/]*[@-~]"  # CSI:ESC [ 参数 中间字节 终止字节
    rb"|\x1b[()#*+][0-9A-B]?"  # 字符集选择 / 对齐测试
    rb"|\x1b[=>]"  # 小键盘模式切换
    rb"|\x1b[@-_]"  # 其余两字节 Fe 转义(注意:@–_ 不含 [ 和 ])
)
_BACKSPACE_RE = re.compile(rb".\x08")  # 字符+退格 成对消去(需循环)


def strip_ansi(data: bytes) -> bytes:
    """剥离 ANSI/控制序列,返回可打印字节流。

    处理:CSI/OSC/DCS/字符集/两字节转义;退格覆盖(`x\\x08`);CR 覆盖语义
    (进度条/重绘:行内按 \\r 分段从 0 列叠加,与终端行为一致)。
    """
    text = _ANSI_RE.sub(b"", data)
    while True:
        new = _BACKSPACE_RE.sub(b"", text)
        if new == text:
            break
        text = new
    text = text.replace(b"\x08", b"")
    if b"\r" in text:
        lines = []
        for line in text.split(b"\n"):
            if b"\r" in line:
                buf = bytearray()
                for seg in line.split(b"\r"):
                    if not seg:
                        continue  # 纯回车:光标回 0 列,不写内容
                    buf = bytearray(seg) + buf[len(seg):]
                line = bytes(buf)
            lines.append(line)
        text = b"\n".join(lines)
    return text


# ---------------------------------------------------------------------------
# 提示识别正则库(命中 → 结构化 waiting_for_input 事件)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PromptPattern:
    """一条交互提示识别规则:作用于 ANSI 清洗后的输出尾部。"""

    prompt_type: str
    regex: re.Pattern[str]
    hint: str  # 给 LLM 的处置建议


PROMPT_PATTERNS: tuple[PromptPattern, ...] = (
    PromptPattern(
        "msf6",
        re.compile(r"msf[56]?(?:\s+[\w./-]+\([^)]*\))?\s*>\s*$"),
        "msfconsole 提示符就绪,可 session_send 下一条命令(use/set/exploit 等)。",
    ),
    PromptPattern(
        "meterpreter",
        re.compile(r"meterpreter\s*>\s*$"),
        "meterpreter 通道就绪(本层只保通道,语义管理属后续 WP)。",
    ),
    PromptPattern(
        "password",
        re.compile(
            r"(?i)(?:password|passphrase)(?:\s+for\s+[^:\n]{0,64})?\s*:\s*$"
        ),
        "在询问口令:确认授权后 session_send 发送;审计/报告侧注意脱敏。",
    ),
    PromptPattern(
        "ssh_yes_no",
        re.compile(r"\(yes/no(?:/\[fingerprint\])?\)\s*\??\s*$", re.IGNORECASE),
        "ssh 主机密钥确认:目标在 scope 内才 send 'yes' 继续。",
    ),
    PromptPattern(
        "yn_bracket",
        re.compile(r"(?i)\[(?:y/n|n/y)(?:/[a-z])*\]\s*$"),
        "Y/n 类询问(sqlmap 等):send 'Y'/'n';回车取大写默认值。",
    ),
)


def detect_prompt(tail_text: str) -> PromptPattern | None:
    """在(已 ANSI 清洗的)输出尾部识别已知交互提示;未命中返回 None。

    所有规则都锚定文本末尾——正文里提到 "password"/"msf6" 不算等待输入。
    """
    for pattern in PROMPT_PATTERNS:
        if pattern.regex.search(tail_text):
            return pattern
    return None


#: 展示面敏感参数屏蔽表(R07 AC04 起):工具名 → 只露字节数的参数名。
#: R08 增补 state_add_cred.secret——登记凭证的调用参数为明文(设计如此,
#: secret 须完整落库),渲染面与 session_send.text 同口径屏蔽(AC05)。
_SENSITIVE_CALL_PARAMS: dict[str, tuple[str, ...]] = {
    "session_send": ("text",),
    "state_add_cred": ("secret",),
}


def mask_call_arguments(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """展示面敏感参数屏蔽(R07 AC04,评审收口抽到本层共享)。

    ``_SENSITIVE_CALL_PARAMS`` 列出的参数(如 ``session_send`` 的 ``text``、
    R08 增补的 ``state_add_cred`` 的 ``secret``)可能是口令等敏感输入:
    TUI 卡头与 headless CLI 渲染一律只露 utf-8 字节数(``***（N字节）``;
    ``errors="replace"``,与审计侧 bytes 口径一致,孤立代理不炸)。其他
    工具/参数原样返回(不拷贝);命中工具返回屏蔽后的拷贝,不改入参。
    """
    params = _SENSITIVE_CALL_PARAMS.get(name)
    if not params:
        return arguments
    masked = dict(arguments)
    for param in params:
        value = masked.get(param)
        if isinstance(value, str):
            masked[param] = f"***（{len(value.encode('utf-8', errors='replace'))}字节）"
    return masked


# ---------------------------------------------------------------------------
# 同步原子小助手(协程里只做调用,不在 async 函数体内直接阻塞;见陷阱 6)
# ---------------------------------------------------------------------------


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _acquire_ctty() -> None:
    """子进程 preexec:把 pty slave 设为控制终端(ssh 直接读 /dev/tty 需要)。

    start_new_session=True 已先执行 setsid;失败不致命(多数工具只看 isatty)。
    """
    try:
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    except OSError:
        pass


def _read_span(path: Path, offset: int, limit: int) -> bytes:
    """从落盘文件读一段原始字节;offset 越过 EOF 返回空。"""
    with open(path, "rb") as fh:
        fh.seek(offset)
        return fh.read(limit)


def _write_attempt(fd: int, data: bytes) -> int:
    return os.write(fd, data)


def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    """整进程组 SIGKILL(与 WP-01 同模式:kill switch 语义=立即)。

    pid/pgid 复用守卫(2026-10-06 对抗评审收口,与 bash 层 _kill_group
    同语义):leader 已被收割(returncode 非 None)时跳过 killpg——空进程组
    的 pgid 可被 OS 回收给陌生进程组,不得错杀;leader 已收割但孙代仍在
    组内的竞态下漏杀该组,如实进 remaining_resources(取舍见 R03.md §7)。
    """
    if proc.returncode is not None:
        return  # leader 已收割:pid/pgid 可能已被复用,不得 killpg
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


# ---------------------------------------------------------------------------
# 工具 schema(与 WP-01 同构,WP-04 直接注册)
# ---------------------------------------------------------------------------

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "session_open",
        "description": (
            "经 pty 启动持久交互会话(msfconsole / ssh / python -i / nc 监听等),"
            "返回 session_id。输出全量落盘(原文,含 ANSI);读用 session_read,"
            "写用 session_send,关用 session_close。会话数有上限,用完要关。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": (
                        "要执行的命令行(经 bash -c,stdin/stdout/stderr 都接 pty)。"
                    ),
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "session_send",
        "description": (
            "向会话写入文本(自动补 \\n 行尾);控制字符可直接发,如 \\x03 是 "
            "Ctrl-C。已退出/已关闭的会话返回 error。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "session_open 返回的 id。",
                },
                "text": {"type": "string", "description": "要写入的内容。"},
            },
            "required": ["session_id", "text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "session_read",
        "description": (
            "读取会话增量输出(ANSI 已清洗;原文在落盘文件)。默认立即返回当前"
            "增量;给 wait_pattern(正则)则等待其出现或超时——timeout_seconds "
            "省略时默认等 30 秒,显式 0 表示不等待。命中已知交互提示时 events "
            "里带 waiting_for_input 结构化事件。has_more=true 表示还有新输出"
            "未读完,可立即再读。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "会话 id。"},
                "wait_pattern": {
                    "type": ["string", "null"],
                    "description": "等待该正则在新输出(已清洗)中出现。",
                    "default": None,
                },
                "timeout_seconds": {
                    "type": ["number", "null"],
                    "description": "等待上限秒数;null 且带 wait_pattern 时默认 30。",
                    "default": None,
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "default": DEFAULT_READ_BUDGET_BYTES,
                    "description": "本次最多返回的原始字节数(视图预算)。",
                },
            },
            "required": ["session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "session_close",
        "description": (
            "关闭会话:运行中的整进程组 SIGKILL,返回最终状态、落盘路径与 "
            "sha256。已自然退出的会话也可 close(释放 fd 并取出哈希)。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "会话 id。"},
            },
            "required": ["session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "session_handoff",
        "description": (
            "将当前代理独占持有的 PTY 会话显式移交给另一个代理(target_agent_id)。"
            "仅当前持有者可发起移交;移交后原持有者失去该会话读写/关闭权限,"
            "由目标代理独占。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "要移交的会话 id。",
                },
                "target_agent_id": {
                    "type": "string",
                    "description": (
                        "接收该会话独占权的目标 agent_id(如 main 或子代理 id)。"
                    ),
                },
                "note": {
                    "type": "string",
                    "description": "可选移交说明(当前工作目录、用户权限、会话状态等)。",
                },
            },
            "required": ["session_id", "target_agent_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "session_list",
        "description": (
            "列出全部会话:状态(running/exited/closed)、持有者 agent_id、pid、"
            "耗时、已落盘字节数、待消费的提示事件数、输出路径。"
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
    },
]


_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _normalize_session_agent_id(agent_id: str) -> str:
    cleaned = str(agent_id or "").strip()
    if not _AGENT_ID_RE.fullmatch(cleaned):
        raise ValueError(
            f"非法 session agent_id: {agent_id!r}"
            "(仅允许字母/数字开头的单段标识 [A-Za-z0-9._-])"
        )
    return cleaned


@dataclass
class _Session:
    """一个 PTY 会话的全部运行时状态。"""

    session_id: str
    command: str
    proc: asyncio.subprocess.Process
    recorder: OutputRecorder
    transport: asyncio.Transport
    master_fd: int
    started_mono: float
    started_wall: float  # 墙钟时间戳(留给审计/报告消费)
    owner_agent_id: str = "main"  # R36-A:绑定创建者 agent_id,默认独占
    handoff_history: list[dict[str, Any]] = field(default_factory=list)
    status: str = "running"  # running / exited / closed
    closing: bool = False  # 我们主动 close 中(区分被杀 closed 与自然退出 exited)
    exit_code: int | None = None
    cursor: int = 0  # LLM 视角已读到的原始字节偏移
    detect_tail: bytes = b""  # 提示识别尾部窗口(原始字节)
    last_event_offset: int = -1  # 上次提示事件触发时的总字节数(去重)
    events: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    epoch: int | None = None  # R11:创建会话时的 boundary 代际
    manifest: OutputManifest | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    data_event: asyncio.Event = field(default_factory=asyncio.Event)
    reader_task: asyncio.Task[None] | None = None


class AgentSessionView:
    """绑定固定 ``agent_id`` 与可选 ``scratch_dir`` 的会话派发视图(R36-A)。

    确保多代理共享同一 ``SessionTool`` 时,每次工具派发的 ``agent_id`` 仅来自
    harness 信任上下文,LLM 无法经参数伪造他人身份抢占 PTY 会话。
    """

    def __init__(
        self,
        tool: SessionTool,
        agent_id: str,
        *,
        scratch_dir: str | Path | None = None,
    ) -> None:
        self._tool = tool
        self.agent_id = _normalize_session_agent_id(agent_id)
        self._scratch_dir = Path(scratch_dir).resolve() if scratch_dir else None

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return await self._tool.dispatch(
            name,
            arguments,
            agent_id=self.agent_id,
            scratch_dir=self._scratch_dir,
        )


class SessionTool:
    """PTY 会话层入口。一个 engagement 一个实例:输出目录与会话表在实例上。"""

    def __init__(
        self,
        output_dir: str | Path,
        *,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        read_budget_bytes: int = DEFAULT_READ_BUDGET_BYTES,
        ring_buffer_bytes: int = DEFAULT_RING_BUFFER_BYTES,
        executor: ToolExecutor | None = None,
    ) -> None:
        if max_sessions <= 0:
            raise ValueError("max_sessions 必须为正")
        if read_budget_bytes <= 0:
            raise ValueError("read_budget_bytes 必须为正")
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._max_sessions = max_sessions
        self._read_budget = read_budget_bytes
        self._ring_bytes = ring_buffer_bytes
        self.executor = executor or ToolExecutor()
        self._sessions: dict[str, _Session] = {}
        # R03 统一关闭:_closed 置位后 session_open 拒绝新会话(与 aclose 幂等
        # 短路配对:开了没人收的口子必须堵上);_close_result 缓存首次清理报告。
        self._closed = False
        self._close_result: dict[str, Any] | None = None
        # R07:可选提示事件回调(签名 (session_id, event);loop 装配接线用于
        # session_prompt 审计——参照 bash 层 on_job_exit 先例。None = 纯工具
        # 使用,行为完全不变;回调异常被捕获,绝不破坏读循环。
        self.on_prompt: Callable[[str, dict[str, Any]], None] | None = None

    # ---------- WP-04 唯一入口 ----------

    def for_agent(
        self,
        agent_id: str,
        *,
        scratch_dir: str | Path | None = None,
    ) -> AgentSessionView:
        """返回绑定受信任 ``agent_id`` 的派发视图(供主/子代理注册工具)。"""
        return AgentSessionView(self, agent_id, scratch_dir=scratch_dir)

    async def dispatch(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str = "main",
        scratch_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        handlers = {
            "session_open": self.session_open,
            "session_send": self.session_send,
            "session_read": self.session_read,
            "session_close": self.session_close,
            "session_handoff": self.session_handoff,
            "session_list": self.session_list,
        }
        handler = handlers[name]  # 未知工具名属编程错误,直接 KeyError
        clean_args = dict(arguments)
        # 严禁调用方经 LLM arguments 注入受信任身份/路径字段
        clean_args.pop("agent_id", None)
        clean_args.pop("scratch_dir", None)
        if name == "session_open":
            return await self.session_open(
                **clean_args, agent_id=agent_id, scratch_dir=scratch_dir
            )
        return await handler(**clean_args, agent_id=agent_id)

    # ---------- 工具实现 ----------

    async def session_open(
        self,
        command: str,
        *,
        agent_id: str = "main",
        scratch_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        owner = _normalize_session_agent_id(agent_id)
        if self._closed:
            return {
                "error": "会话层已关闭(run 已收尾),拒绝开新会话",
                "status": "closed",
            }
        session_id = "s-" + uuid.uuid4().hex[:10]
        try:
            async with self.executor.generation() as epoch:
                active = [
                    s for s in self._sessions.values() if s.status != "closed"
                ]
                if len(active) >= self._max_sessions:
                    return {
                        "error": (
                            f"已达会话上限 {self._max_sessions}(未关闭会话 "
                            f"{len(active)} 个);先 session_close 释放再开。"
                        )
                    }
                return await self._open_session(
                    command,
                    session_id,
                    epoch,
                    owner_agent_id=owner,
                    scratch_dir=scratch_dir,
                )
        except ExecutionPaused as exc:
            return {"error": str(exc), "session_id": None, "status": "paused"}

    async def _open_session(
        self,
        command: str,
        session_id: str,
        epoch: int | None,
        *,
        owner_agent_id: str = "main",
        scratch_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        master, slave = pty.openpty()
        _set_winsize(slave, _PTY_ROWS, _PTY_COLS)
        spawn_kwargs: dict[str, Any] = {
            "stdin": slave,
            "stdout": slave,
            "stderr": slave,
            "preexec_fn": _acquire_ctty,
            "term": "xterm-256color",
        }
        if scratch_dir is not None and self.executor.boundary is None:
            spawn_kwargs["scratch_dir"] = scratch_dir
        try:
            proc = await self.executor.spawn(
                ["bash", "-c", command],
                **spawn_kwargs,
            )
        except Exception:
            os.close(master)
            os.close(slave)
            raise
        os.close(slave)

        loop = asyncio.get_running_loop()
        reader: asyncio.StreamReader = asyncio.StreamReader(
            limit=_READ_CHUNK_BYTES * 4
        )
        try:
            transport, _ = await loop.connect_read_pipe(
                lambda: asyncio.StreamReaderProtocol(reader),
                os.fdopen(master, "rb", buffering=0),
            )
        except Exception:
            _kill_process_group(proc)
            await proc.wait()
            os.close(master)
            raise
        try:
            recorder = OutputRecorder(
                self.output_dir,
                session_id,
                ring_buffer_bytes=self._ring_bytes,
                split=False,
            )
        except OSError as exc:
            _kill_process_group(proc)
            await proc.wait()
            transport.close()
            is_disk_full = getattr(exc, "errno", None) in (
                errno.ENOSPC,
                getattr(errno, "EDQUOT", None),
            )
            return {
                "session_id": None,
                "status": "error",
                "error_kind": "disk_full" if is_disk_full else "io_error",
                "error": format_io_error("创建会话输出文件", exc, path=self.output_dir),
            }
        try:
            os.chmod(recorder.combined_path, 0o600)
        except Exception:
            _kill_process_group(proc)
            await proc.wait()
            transport.close()
            recorder.finalize()
            with contextlib.suppress(OSError):
                os.unlink(recorder.combined_path)
            raise
        session = _Session(
            session_id=session_id,
            command=command,
            proc=proc,
            recorder=recorder,
            transport=transport,
            master_fd=master,
            started_mono=time.monotonic(),
            started_wall=time.time(),
            owner_agent_id=owner_agent_id,
            epoch=epoch,
        )
        self._sessions[session_id] = session
        session.reader_task = asyncio.create_task(self._reader_loop(session, reader))
        result = {
            "session_id": session_id,
            "owner_agent_id": owner_agent_id,
            "status": "running",
            "pid": proc.pid,
            "output_path": str(recorder.combined_path),
            "sha256": None,
            "note": (
                "用 session_send 写入(自动补行尾),session_read 读增量输出"
                "(可带 wait_pattern 等待),session_handoff 显式移交给其他代理,"
                "session_close 关闭并释放配额。"
            ),
        }
        if self.executor.boundary_id is not None:
            result["boundary_id"] = self.executor.boundary_id
            result["epoch"] = session.epoch
        return result

    def _get(self, session_id: str) -> tuple[_Session | None, dict[str, Any] | None]:
        session = self._sessions.get(session_id)
        if session is None:
            return None, {
                "error": f"未知 session_id: {session_id!r}",
                "session_id": session_id,
            }
        return session, None

    @staticmethod
    def _check_owner(
        session: _Session, agent_id: str, op: str
    ) -> dict[str, Any] | None:
        caller = _normalize_session_agent_id(agent_id)
        if session.owner_agent_id == caller:
            return None
        return {
            "error": (
                f"拒绝越权执行 {op}:PTY 会话 {session.session_id} 当前由 "
                f"{session.owner_agent_id} 独占,{caller} 无权操作"
                "(需持有者先调用 session_handoff 显式移交)"
            ),
            "error_kind": "session_ownership_denied",
            "session_id": session.session_id,
            "owner_agent_id": session.owner_agent_id,
            "caller_agent_id": caller,
        }

    async def session_send(
        self, session_id: str, text: str, *, agent_id: str = "main"
    ) -> dict[str, Any]:
        session, err = self._get(session_id)
        if err is not None:
            return err
        if owner_err := self._check_owner(session, agent_id, "session_send"):
            return owner_err
        if session.status != "running":
            return {
                "error": f"会话已结束(status={session.status}),无法写入",
                "session_id": session_id,
                "status": session.status,
            }
        data = text.encode("utf-8", errors="replace")
        if not data.endswith(b"\n"):
            data += b"\n"  # 规格:自动补行尾
        total = 0
        deadline = time.monotonic() + _SEND_RETRY_SECONDS
        view = memoryview(data)
        while total < len(data):
            try:
                total += _write_attempt(session.master_fd, view[total:])
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return {
                        "error": "pty 写入持续阻塞(对端不读),放弃",
                        "session_id": session_id,
                        "bytes_written": total,
                    }
                await asyncio.sleep(0.01)
            except OSError as exc:
                return {
                    "error": f"写入失败: {exc}(会话可能刚退出)",
                    "session_id": session_id,
                    "bytes_written": total,
                }
        return {
            "session_id": session_id,
            "owner_agent_id": session.owner_agent_id,
            "status": session.status,
            "bytes_written": total,
        }

    async def session_read(
        self,
        session_id: str,
        *,
        wait_pattern: str | None = None,
        timeout_seconds: float | None = None,
        limit: int | None = None,
        agent_id: str = "main",
    ) -> dict[str, Any]:
        session, err = self._get(session_id)
        if err is not None:
            return err
        if owner_err := self._check_owner(session, agent_id, "session_read"):
            return owner_err
        if limit is None:
            limit = self._read_budget
        if limit <= 0:
            return {"error": "limit 必须为正", "session_id": session_id}
        pattern = None
        if wait_pattern is not None:
            try:
                pattern = re.compile(wait_pattern)
            except re.error as exc:
                return {
                    "error": f"wait_pattern 非法正则: {exc}",
                    "session_id": session_id,
                }
        # 带 pattern 即隐含等待意图;显式 0 = 不等待
        wait_seconds = timeout_seconds
        if pattern is not None and wait_seconds is None:
            wait_seconds = 30.0
        deadline = time.monotonic() + wait_seconds if wait_seconds else None

        acc = bytearray()
        matched: bool | None = None if pattern is None else False
        timed_out = False
        while True:
            session.data_event.clear()  # 先清再读:判定期间到达的块会重新置位,不丢唤醒
            raw = _read_span(session.recorder.combined_path, session.cursor, limit)
            if raw:
                session.cursor += len(raw)
                acc.extend(raw)
            if pattern is not None and acc:
                haystack = strip_ansi(bytes(acc[-_WAIT_MATCH_BYTES:])).decode(
                    "utf-8", errors="replace"
                )
                if pattern.search(haystack):
                    matched = True
                    break
            now = time.monotonic()
            if deadline is None:  # 非等待模式:读当前增量一次即返回
                break
            if now >= deadline:
                timed_out = True
                break
            if len(acc) >= _WAIT_ACCUM_CAP:
                break  # 保险:等待期间输出过量,先返回让 LLM 分页
            if session.status != "running" and not raw:
                break  # 会话已终结且无新数据,不必傻等
            try:
                await asyncio.wait_for(
                    session.data_event.wait(), timeout=max(0.0, deadline - now)
                )
            except TimeoutError:
                timed_out = True
                break

        view = strip_ansi(bytes(acc[-limit:])).decode("utf-8", errors="replace")
        events = session.events
        session.events = []
        return {
            "session_id": session_id,
            "status": session.status,
            "new_output": view,
            "new_bytes": len(acc),
            "cursor": session.cursor,
            "total_bytes": session.recorder.bytes_total,
            "has_more": session.cursor < session.recorder.bytes_total,
            "events": events,
            "matched": matched,
            "timed_out": timed_out,
            "output_path": str(session.recorder.combined_path),
            "sha256": session.manifest.sha256 if session.manifest else None,
        }

    async def session_close(
        self, session_id: str, *, agent_id: str = "main"
    ) -> dict[str, Any]:
        session, err = self._get(session_id)
        if err is not None:
            return err
        if owner_err := self._check_owner(session, agent_id, "session_close"):
            return owner_err
        if session.status == "running":
            session.closing = True
            _kill_process_group(session.proc)
        try:
            await asyncio.wait_for(session.done.wait(), timeout=5)
        except TimeoutError:
            return {
                "session_id": session_id,
                "status": session.status,
                "error": "SIGKILL 后 5 秒内未能收割会话,请人工核查",
            }
        try:
            session.transport.close()
        except OSError:
            pass  # EOF 后 transport 可能已自闭合
        if session.status == "running":
            session.status = "closed"  # 我们杀的;自然退出的保持 exited
        result = self._result(session)
        result["note"] = "会话已关闭,配额释放;原文输出保留在 output_path"
        return result

    async def session_handoff(
        self,
        session_id: str,
        target_agent_id: str,
        *,
        note: str = "",
        agent_id: str = "main",
    ) -> dict[str, Any]:
        """将当前持有者独占的 PTY 会话显式移交给另一个代理(R36-A)。"""
        session, err = self._get(session_id)
        if err is not None:
            return err
        if owner_err := self._check_owner(session, agent_id, "session_handoff"):
            return owner_err
        if session.status == "closed":
            return {
                "error": f"会话 {session_id} 已关闭(status=closed),无法移交",
                "session_id": session_id,
                "status": session.status,
            }
        try:
            target = _normalize_session_agent_id(target_agent_id)
        except ValueError as exc:
            return {"error": str(exc), "session_id": session_id}
        previous = session.owner_agent_id
        session.owner_agent_id = target
        clean_note = str(note or "").strip()
        session.handoff_history.append(
            {
                "from_agent_id": previous,
                "to_agent_id": target,
                "note": clean_note,
                "ts": time.time(),
            }
        )
        return {
            "handed_off": True,
            "session_id": session_id,
            "from_agent_id": previous,
            "to_agent_id": target,
            "owner_agent_id": target,
            "status": session.status,
            "note": clean_note,
        }

    async def session_list(self, *, agent_id: str = "main") -> dict[str, Any]:
        caller = _normalize_session_agent_id(agent_id)
        now = time.monotonic()
        entries = []
        for s in self._sessions.values():
            command = s.command
            if len(command) > _COMMAND_DISPLAY_LIMIT:
                command = command[:_COMMAND_DISPLAY_LIMIT] + "…"
            entries.append(
                {
                    "session_id": s.session_id,
                    "owner_agent_id": s.owner_agent_id,
                    "owned_by_me": s.owner_agent_id == caller,
                    "command": command,
                    "status": s.status,
                    "pid": s.proc.pid,
                    "exit_code": s.exit_code,
                    "elapsed_seconds": round(now - s.started_mono, 1),
                    "total_bytes": s.recorder.bytes_total,
                    "pending_events": len(s.events),
                    "output_path": str(s.recorder.combined_path),
                }
            )
        return {"sessions": entries, "count": len(entries)}

    async def close_agent_sessions(self, agent_id: str) -> dict[str, Any]:
        """仅收割当前仍由指定 ``agent_id`` 持有的会话(已移交他人的会话不受影响)。"""
        owner = _normalize_session_agent_id(agent_id)
        targets = [
            s
            for s in self._sessions.values()
            if s.owner_agent_id == owner and s.status != "closed"
        ]
        if not targets:
            return {
                "cleanup_status": "ok",
                "remaining_resources": [],
                "errors": [],
                "closed_session_ids": [],
            }
        errors: list[str] = []
        for session in targets:
            if session.status == "running" and not session.done.is_set():
                session.closing = True
                try:
                    _kill_process_group(session.proc)
                except OSError as exc:
                    errors.append(f"会话 {session.session_id}: 杀进程组异常: {exc!r}")
        waits = [s.done.wait() for s in targets if not s.done.is_set()]
        if waits:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*waits), timeout=CLOSE_REAP_TIMEOUT_SECONDS
                )
            except TimeoutError:
                pass
        remaining: list[dict[str, Any]] = []
        closed_ids: list[str] = []
        for session in targets:
            if session.done.is_set():
                if session.status == "running":
                    session.status = "closed"
                closed_ids.append(session.session_id)
            else:
                remaining.append(
                    {
                        "kind": "session",
                        "session_id": session.session_id,
                        "owner_agent_id": session.owner_agent_id,
                        "command": session.command,
                        "pid": session.proc.pid,
                        "status": session.status,
                    }
                )
            try:
                session.transport.close()
            except OSError:
                pass
        return {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
            "closed_session_ids": closed_ids,
        }

    async def retire(self) -> dict[str, Any]:
        """收割当前代际；成功后作废旧 id，但不关闭共享 executor。"""
        result = await self._reap_sessions()
        if result["cleanup_status"] == "ok":
            self._sessions.clear()
        return result

    async def aclose(self) -> dict[str, Any]:
        """永久关闭会话层并有界收割全部未完结会话。"""
        if self._close_result is not None:
            return self._close_result
        self._closed = True
        self.executor.close()
        result = await self._reap_sessions()
        self._close_result = result
        return result

    async def _reap_sessions(self) -> dict[str, Any]:
        errors: list[str] = []
        for session in self._sessions.values():
            if session.status == "running" and not session.done.is_set():
                session.closing = True
                try:
                    _kill_process_group(session.proc)
                except OSError as exc:
                    errors.append(f"会话 {session.session_id}: 杀进程组异常: {exc!r}")
        waits = [
            s.done.wait() for s in self._sessions.values() if not s.done.is_set()
        ]
        if waits:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*waits), timeout=CLOSE_REAP_TIMEOUT_SECONDS
                )
            except TimeoutError:
                pass
        remaining: list[dict[str, Any]] = []
        for session in self._sessions.values():
            if session.done.is_set():
                if session.status == "running":
                    session.status = "closed"
            else:
                remaining.append(
                    {
                        "kind": "session",
                        "session_id": session.session_id,
                        "command": session.command,
                        "pid": session.proc.pid,
                        "status": session.status,
                    }
                )
            try:
                session.transport.close()
            except OSError:
                pass
        return {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
        }

    # ---------- 内部:读循环、提示识别、结果装配 ----------

    async def _reader_loop(
        self, session: _Session, reader: asyncio.StreamReader
    ) -> None:
        """持续收集输出;leader 退出后有界排空,避免逃逸后代永久占住 slave。"""
        async def close_after_drain_timeout() -> None:
            await wait_for_exit(session.proc)
            await asyncio.sleep(OUTPUT_DRAIN_TIMEOUT_SECONDS)
            note = "输出可能未收尽: leader 已退出,后代仍持有 PTY slave"
            session.error = f"{session.error};{note}" if session.error else note
            session.transport.close()

        drain_guard = asyncio.create_task(close_after_drain_timeout())
        try:
            while True:
                try:
                    chunk = await reader.read(_READ_CHUNK_BYTES)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        # Linux PTY 末尾的 EIO 可能压过 StreamReader 已有缓冲;
                        # 清异常并标 EOF,先读净缓冲,后续 read 再返回 b""。
                        reader.set_exception(None)
                        reader.feed_eof()
                        chunk = await reader.read(_READ_CHUNK_BYTES)
                    else:
                        raise
                if not chunk:
                    break
                session.recorder.feed(chunk)
                session.detect_tail = (
                    session.detect_tail + chunk
                )[-_TAIL_DETECT_BYTES:]
                self._detect_prompt(session)
                session.data_event.set()
        except Exception as exc:  # 读循环不许静默死:异常记录进会话结果
            session.error = f"读取循环异常: {exc!r}"
        finally:
            drain_guard.cancel()
            await asyncio.gather(drain_guard, return_exceptions=True)
            session.exit_code = await wait_for_exit(session.proc)  # leader 已收割
            if session.status == "running":
                # 我们发起 close 杀掉的记 closed;自然退出的记 exited
                session.status = "closed" if session.closing else "exited"
            session.manifest = session.recorder.finalize()
            if session.manifest.storage_error:
                note = (
                    f"{session.manifest.storage_error} "
                    f"(已落盘 {session.manifest.total_bytes} 字节 / "
                    f"未落盘 {session.manifest.dropped_bytes} 字节)"
                )
                session.error = f"{session.error};{note}" if session.error else note
            session.recorder.release_ring()
            session.done.set()
            session.data_event.set()  # 唤醒可能在等待的 session_read

    def _detect_prompt(self, session: _Session) -> None:
        """在输出尾部窗口识别提示;同一输出位置只触发一次(防重绘重复上报)。"""
        text = strip_ansi(session.detect_tail).decode("utf-8", errors="replace")
        pattern = detect_prompt(text)
        if pattern is None:
            return
        if session.recorder.bytes_total == session.last_event_offset:
            return
        session.last_event_offset = session.recorder.bytes_total
        matched = pattern.regex.search(text)
        event: dict[str, Any] = {
            "type": "waiting_for_input",
            "prompt_type": pattern.prompt_type,
            "text": matched.group(0).strip() if matched else "",
            "hint": pattern.hint,
            "offset": session.recorder.bytes_total,
            "owner_agent_id": session.owner_agent_id,
        }
        session.events.append(event)
        # R07:检测时同步触发审计回调(生成一次触发一次;read 排空不重复)。
        # 回调是观测面:异常吞掉,绝不破坏读循环。
        if self.on_prompt is not None:
            with contextlib.suppress(Exception):
                self.on_prompt(session.session_id, dict(event))

    @staticmethod
    def _result(session: _Session) -> dict[str, Any]:
        m = session.manifest
        result: dict[str, Any] = {
            "session_id": session.session_id,
            "owner_agent_id": session.owner_agent_id,
            "status": session.status,
            "exit_code": session.exit_code,
            "output_path": str(session.recorder.combined_path),
            "sha256": m.sha256 if m else None,
            "total_bytes": m.total_bytes if m else session.recorder.bytes_total,
            # PTY 单流:分流字段固定为 None(与 WP-01 返回结构对齐)
            "stdout_path": None,
            "stdout_sha256": None,
            "stderr_path": None,
            "stderr_sha256": None,
        }
        if session.error:
            result["error"] = session.error
        return result
