"""Bash 与 PTY 共用的进程创建适配器。

缺省 adapter 保留传统执行行为；注入 boundary 后由同一份网络/环境契约
创建两类工具进程。代际闸只协调新 spawn 与注册，不代替工具的收割逻辑。
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any


async def wait_for_exit(process: asyncio.subprocess.Process) -> int:
    """等待 child watcher 收割 leader，不等待其后代持有的管道断开。"""
    # asyncio 没有与管道断开解耦的进程退出 Event，只能回读 returncode。
    while process.returncode is None:  # noqa: ASYNC110
        await asyncio.sleep(0.02)
    return process.returncode


class ExecutionPaused(RuntimeError):
    """scope 换代或执行层关闭期间拒绝创建新工具进程。"""


#: R33:向 legacy 子进程暴露当前代理受控临时工作区的环境变量名。
SCRATCH_DIR_ENV = "FOAM_SCRATCH_DIR"
#: R37-A:向 legacy 子进程暴露 HTTP 证据代理地址的环境变量名。
HTTP_PROXY_ENV = "FOAM_HTTP_PROXY"


def _prepare_scratch_dir(
    override: str | Path | None, default: Path | None
) -> Path | None:
    """同步解析并确保受控临时工作区存在且非符号链接(避免 async 体直接触碰 Path)。"""
    target = Path(override).resolve() if override is not None else default
    if target is None:
        return None
    if target.is_symlink():
        raise ValueError(f"受控临时区路径不得为符号链接: {target}")
    target.mkdir(parents=True, exist_ok=True)
    return target


class ToolExecutor:
    """统一 legacy/protected spawn，不暴露特权管理命令给工具调用方。"""

    def __init__(
        self,
        *,
        boundary: Any | None = None,
        scratch_dir: str | Path | None = None,
        proxy_url: str | None = None,
    ) -> None:
        if boundary is not None and scratch_dir is not None:
            raise ValueError("protected 模式禁止注入宿主机 scratch_dir")
        if boundary is not None and proxy_url is not None:
            raise ValueError("protected 模式禁止注入宿主机 HTTP 代理")
        self.boundary = boundary
        self.scratch_dir: Path | None = (
            Path(scratch_dir).resolve() if scratch_dir is not None else None
        )
        self.proxy_url: str | None = (
            str(proxy_url).strip() if proxy_url and str(proxy_url).strip() else None
        )
        self._accepting = True
        self._closed = False
        self._generation_lock = asyncio.Lock()

    def set_proxy_url(self, proxy_url: str | None) -> None:
        """为 legacy 模式动态绑定/清除本机 HTTP 证据代理地址(protected 严禁注入)。"""
        cleaned = (
            str(proxy_url).strip() if proxy_url and str(proxy_url).strip() else None
        )
        if self.boundary is not None and cleaned is not None:
            raise ValueError("protected 模式禁止注入宿主机 HTTP 代理")
        self.proxy_url = cleaned

    @property
    def boundary_id(self) -> str | None:
        if self.boundary is None:
            return None
        return self.boundary.boundary_id

    @property
    def epoch(self) -> int | None:
        if self.boundary is None:
            return None
        return self.boundary.epoch

    def capabilities(self) -> dict[str, Any]:
        if self.boundary is None:
            return {
                "execution_mode": "legacy",
                "network": "unrestricted",
                "environment": "inherited",
                "scope": "bash-parameter-heuristic-only",
            }
        return {
            "execution_mode": "protected",
            **self.boundary.capabilities(),
        }

    @asynccontextmanager
    async def generation(self) -> AsyncIterator[int | None]:
        """在锁内完成 spawn 与 job/session 注册，阻止换代竞态。"""
        async with self._generation_lock:
            self._ensure_accepting()
            yield self.epoch

    @asynccontextmanager
    async def generation_transition(self) -> AsyncIterator[None]:
        """停住新注册并等待在途 spawn；仅成功退出时恢复新代际。"""
        self.pause_new()
        async with self._generation_lock:
            if self._closed:
                raise ExecutionPaused("执行层已关闭，拒绝 scope 换代")
            yield
            self.resume_new()

    def pause_new(self) -> None:
        self._accepting = False

    def resume_new(self) -> None:
        if not self._closed:
            self._accepting = True

    def close(self) -> None:
        self._closed = True
        self._accepting = False

    def _ensure_accepting(self) -> None:
        if self._closed or not self._accepting:
            raise ExecutionPaused("执行层正在换代或已关闭，拒绝创建新工具进程")

    async def spawn(
        self,
        argv: list[str],
        *,
        stdin: Any = None,
        stdout: Any = None,
        stderr: Any = None,
        preexec_fn: Any = None,
        term: str | None = None,
        scratch_dir: str | Path | None = None,
    ) -> asyncio.subprocess.Process:
        if self._closed:
            raise ExecutionPaused("执行层已关闭，拒绝创建新工具进程")
        if self.boundary is not None and scratch_dir is not None:
            raise ValueError("protected 模式禁止注入宿主机 scratch_dir")
        kwargs: dict[str, Any] = {
            "stdin": stdin,
            "stdout": stdout,
            "stderr": stderr,
            "start_new_session": True,
            "close_fds": True,
        }
        if preexec_fn is not None:
            kwargs["preexec_fn"] = preexec_fn
        if self.boundary is None:
            spawn_argv = argv
            effective_scratch = _prepare_scratch_dir(scratch_dir, self.scratch_dir)
            env: dict[str, str] | None = None
            if effective_scratch is not None:
                env = dict(os.environ)
                env[SCRATCH_DIR_ENV] = str(effective_scratch)
                kwargs["cwd"] = effective_scratch
            if self.proxy_url is not None:
                env = dict(os.environ) if env is None else env
                env["HTTP_PROXY"] = self.proxy_url
                env["HTTPS_PROXY"] = self.proxy_url
                env["http_proxy"] = self.proxy_url
                env["https_proxy"] = self.proxy_url
                env[HTTP_PROXY_ENV] = self.proxy_url
            if term is not None:
                env = dict(os.environ) if env is None else env
                env["TERM"] = term
            kwargs["env"] = env
        else:
            spawn_argv = self.boundary.tool_argv(argv)
            kwargs["env"] = self.boundary.tool_env(term)
            kwargs["cwd"] = Path(self.boundary.workdir)
            kwargs.update(self.boundary.spawn_kwargs())
        return await asyncio.create_subprocess_exec(*spawn_argv, **kwargs)
