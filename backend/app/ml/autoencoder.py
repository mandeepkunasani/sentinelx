"""Dense autoencoder anomaly detector (PyTorch). Trained on benign traffic only; the anomaly score
is per-row reconstruction error. Exposes a tiny sklearn-like API so the pipeline code is uniform."""
import numpy as np

try:
    import torch
    from torch import nn
    HAS_TORCH = True
except Exception:  # pragma: no cover - torch optional at import time
    HAS_TORCH = False


if HAS_TORCH:
    class _AE(nn.Module):
        def __init__(self, d: int, hidden: int = 32, code: int = 8):
            super().__init__()
            self.enc = nn.Sequential(nn.Linear(d, hidden), nn.ReLU(), nn.Linear(hidden, code), nn.ReLU())
            self.dec = nn.Sequential(nn.Linear(code, hidden), nn.ReLU(), nn.Linear(hidden, d))

        def forward(self, x):
            return self.dec(self.enc(x))


class AutoencoderDetector:
    def __init__(self, hidden: int = 32, code: int = 8, epochs: int = 25, lr: float = 1e-3, batch: int = 256,
                 seed: int = 0):
        if not HAS_TORCH:
            raise RuntimeError("PyTorch is required for the autoencoder model")
        self.hidden, self.code, self.epochs, self.lr, self.batch, self.seed = hidden, code, epochs, lr, batch, seed
        self.net = None
        self.history: list[float] = []

    def fit(self, X: np.ndarray, X_val: np.ndarray | None = None):
        torch.manual_seed(self.seed)
        torch.set_num_threads(2)
        X = torch.tensor(np.asarray(X, dtype=np.float32))
        self.d = X.shape[1]
        self.net = _AE(self.d, self.hidden, self.code)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        loss_fn = nn.MSELoss()
        g = torch.Generator().manual_seed(self.seed)
        best, best_state, patience = float("inf"), None, 0
        for _ in range(self.epochs):
            self.net.train()
            perm = torch.randperm(len(X), generator=g)
            for i in range(0, len(X), self.batch):
                xb = X[perm[i:i + self.batch]]
                opt.zero_grad()
                loss = loss_fn(self.net(xb), xb)
                loss.backward()
                opt.step()
            val = float(np.mean(self.score_samples(X_val))) if X_val is not None else float(loss)
            self.history.append(val)
            if val < best - 1e-5:   # early stopping on benign validation error
                best, patience = val, 0
                best_state = {k: v.clone() for k, v in self.net.state_dict().items()}
            else:
                patience += 1
                if patience >= 4:
                    break
        if best_state:
            self.net.load_state_dict(best_state)
        return self

    def _errors(self, X) -> np.ndarray:
        self.net.eval()
        with torch.no_grad():
            x = torch.tensor(np.asarray(X, dtype=np.float32))
            return ((self.net(x) - x) ** 2).numpy()

    def score_samples(self, X) -> np.ndarray:
        """Higher = more anomalous."""
        return self._errors(X).mean(axis=1)

    def feature_errors(self, X) -> np.ndarray:
        return self._errors(X)

    def __getstate__(self):
        s = self.__dict__.copy()
        s["net_state"] = {k: v.cpu() for k, v in self.net.state_dict().items()} if self.net else None
        s["net"] = None
        return s

    def __setstate__(self, s):
        state = s.pop("net_state", None)
        self.__dict__.update(s)
        if state is not None:
            self.net = _AE(self.d, self.hidden, self.code)
            self.net.load_state_dict(state)
