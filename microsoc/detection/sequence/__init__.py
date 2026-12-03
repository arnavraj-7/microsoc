"""Session model: an LSTM over each source IP's recent requests.

The payload BiLSTM looks at one request at a time. This model looks at *behaviour*: the
shape of the last 20 requests from an IP (methods, status codes, login attempts, new paths,
timing). It catches patterns that stay under the fixed rule thresholds, such as a
low-and-slow brute force at one attempt every few seconds.

Order of the files: ``features.py`` (requests to numbers), ``model.py`` (the network), ``simulate.py``
(training sessions), ``train.py`` (learning), ``detector.py`` (live use, called by ``hybrid.py``).
"""

SESSION_LABELS = ["normal", "brute_force", "scan", "flood"]  # position = class number, as in lstm/__init__.py
WINDOW = 20  # requests per IP the model looks at
MIN_EVENTS = 8  # below this there is too little behaviour to judge, so the detector stays silent
