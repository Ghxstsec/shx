"""Turn-taking between the human and the agent."""

from __future__ import annotations

import time

from .models import Lease


class LeaseManager:
    def __init__(self, allow_agent_preempt: bool = False) -> None:
        self._leases: dict[str, Lease] = {}
        self.allow_agent_preempt = allow_agent_preempt

    def get(self, session_id: str) -> Lease | None:
        lease = self._leases.get(session_id)
        if lease is not None and not lease.alive():
            self._leases.pop(session_id, None)
            return None
        return lease

    def acquire(
        self,
        session_id: str,
        holder: str,
        ttl: float = 15.0,
        *,
        force: bool = False,
    ) -> tuple[bool, Lease | None]:
        current = self.get(session_id)
        if current is not None and current.holder == holder:
            current.acquired_at = time.time()
            current.ttl = ttl
            return True, current

        if current is not None:
            requester_is_human = holder.startswith("human")
            if requester_is_human or (force and self.allow_agent_preempt):
                pass  # humans always win; agents only when explicitly allowed
            else:
                return False, current

        lease = Lease(session_id=session_id, holder=holder, acquired_at=time.time(), ttl=ttl)
        self._leases[session_id] = lease
        return True, lease

    def heartbeat(self, session_id: str, holder: str, ttl: float = 15.0) -> bool:
        current = self.get(session_id)
        if current is None or current.holder != holder:
            return False
        current.acquired_at = time.time()
        current.ttl = ttl
        return True

    def release(self, session_id: str, holder: str | None = None) -> bool:
        current = self._leases.get(session_id)
        if current is None:
            return False
        if holder is not None and current.holder != holder:
            return False
        self._leases.pop(session_id, None)
        return True

    def snapshot(self) -> dict[str, str]:
        return {sid: lease.holder for sid, lease in self._leases.items() if lease.alive()}
