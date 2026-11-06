"""DesiredState: the versioned contract between the control plane and the data plane."""

from fwpro.state.models import *  # noqa: F401,F403
from fwpro.state.validation import StateValidationError, validate_state  # noqa: F401
