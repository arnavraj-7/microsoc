"""Character-level BiLSTM that classifies HTTP request payloads.

An LSTM is a neural network that reads a sequence step by step and remembers what came before. "Bi" means
one reads left to right and another right to left, so every character is judged with context on both sides.

Order of the files: ``vocab.py`` (text to numbers), ``model.py`` (the network), ``csic.py`` and ``synth.py``
(training data), ``train.py`` (learning), ``evaluate.py`` (measuring), ``infer.py`` (live use).
"""

# Output classes. The position is the class number in training, so do not reorder without retraining.
LABELS = ["normal", "sqli", "xss", "abnormal"]
