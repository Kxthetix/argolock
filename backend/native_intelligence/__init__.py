"""Contracts for Argolock's provider-independent intelligence runtime.

This package currently defines interfaces only. It deliberately exposes no
default predictor: predictions require an explicitly registered implementation
and a versioned, locally available model artifact.
"""

from .contracts import (
    ConfidenceAssessment,
    EvidenceReference,
    InferenceLimits,
    InferenceRequest,
    Prediction,
    PredictionStatus,
    RuntimeDescriptor,
    TaskKind,
)
from .data import LocalDatasetPreparer
from .errors import (
    ArtifactIntegrityError,
    DatasetPreparationError,
    InvalidPredictionError,
    RuntimeUnavailableError,
    TrainingDataError,
)
from .ports import DataPreparationPort, DatasetManifest, InferencePort, TrainingPort, TrainingReport
from .runtime import LocalFindingClassifierRuntime
from .training import NaiveBayesTrainer

__all__ = [
    "ArtifactIntegrityError",
    "ConfidenceAssessment",
    "DatasetPreparationError",
    "DatasetManifest",
    "DataPreparationPort",
    "EvidenceReference",
    "InferenceLimits",
    "InferencePort",
    "InferenceRequest",
    "InvalidPredictionError",
    "LocalDatasetPreparer",
    "LocalFindingClassifierRuntime",
    "NaiveBayesTrainer",
    "Prediction",
    "PredictionStatus",
    "RuntimeDescriptor",
    "RuntimeUnavailableError",
    "TaskKind",
    "TrainingDataError",
    "TrainingPort",
    "TrainingReport",
]
