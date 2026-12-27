"""AgentTrap — capture-only detection & deception for autonomous AI pentest agents.

Defensive research tool. Inspired by the *detection* value of NebuSec's ArtexPot,
rebuilt WITHOUT any offensive capability:

  * No code is ever executed on a visitor ("no hack-back").
  * No C2, no implant, no remote-code-execution payloads.
  * Decoys are inert: they only mint signed honeytokens and log who touches them.

The tool observes behaviour and raises alerts. That is the whole contract.

Use only on systems you own or are explicitly authorised to defend.
"""

__version__ = "0.1.0"

from .store import Store
from .tokens import TokenMinter
from .fingerprint import score_session, score_ip, SIGNALS
from .canary import Canary
from .alerts import AlertSink
from .blocklist import BlockList
from .evidence import build_evidence, render_text
from . import decoys, tarpit

__all__ = [
    "Store",
    "TokenMinter",
    "score_session",
    "score_ip",
    "SIGNALS",
    "Canary",
    "AlertSink",
    "BlockList",
    "build_evidence",
    "render_text",
    "decoys",
    "tarpit",
    "__version__",
]
