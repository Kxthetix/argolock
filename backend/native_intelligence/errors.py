"""Errors used by the native intelligence boundary."""


class NativeIntelligenceError(RuntimeError):
    """Base class for native intelligence runtime errors."""


class RuntimeUnavailableError(NativeIntelligenceError):
    """Raised when no ready implementation is registered for a task."""


class ArtifactIntegrityError(NativeIntelligenceError):
    """Raised when a local model artifact does not match its manifest."""


class InvalidPredictionError(NativeIntelligenceError):
    """Raised when inference output violates the prediction contract."""


class DatasetPreparationError(NativeIntelligenceError):
    """Raised when supplied records cannot form a valid local dataset."""


class TrainingDataError(NativeIntelligenceError):
    """Raised when a prepared dataset cannot support the requested training run."""
