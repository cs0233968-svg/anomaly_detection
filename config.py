class Config:
    # ─── Email Settings ─────────────────────────────────────
    SENDER_EMAIL = "cs0233968@gmail.com"
    RECEIVER_EMAIL = "cs0233968@gmail.com"
    APP_PASSWORD = "uuysetmckeighttm"
    EMAIL_COOLDOWN = 300  # 5 minutes between emails

    # ─── Model Paths ─────────────────────────────────────────
    MODEL_PATH = "model.pkl"
    SCALER_PATH = "scaler.pkl"
    FEATURES_PATH = "cicids_features.pkl"

    # ─── App Settings ────────────────────────────────────────
    SECRET_KEY = "sentinel-secret-key-2026"
    PORT = 8080
    DEBUG = False

    # ─── Capture Settings ────────────────────────────────────
    SAVE_EVERY = 10  # Save every 10 packets
    MAX_RECORDS = 100  # Max records shown on dashboard

    # ─── Users ───────────────────────────────────────────────
    USERS = {
        "admin": "Sentinel2026!"
    }
