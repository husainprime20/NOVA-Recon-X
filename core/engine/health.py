from dataclasses import dataclass


@dataclass(frozen=True)
class EngineStatus:
    name: str
    version: str
    status: str


def get_engine_status() -> EngineStatus:
    return EngineStatus(
        name="NOVA Recon X",
        version="0.1.0",
        status="operational",
    )
