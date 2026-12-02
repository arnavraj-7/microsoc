"""Session model: an LSTM over each source IP's recent requests.

The payload BiLSTM looks at one request at a time. This model looks at *behaviour*: the
shape of the last 20 requests from an IP (methods, status codes, login attempts, new paths,
timing). It catches patterns that stay under the fixed rule thresholds, such as a
low-and-slow brute force at one attempt every few seconds.
"""

SESSION_LABELS = ["normal", "brute_force", "scan", "flood"]
WINDOW = 20
MIN_EVENTS = 8
