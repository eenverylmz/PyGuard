"""Application settings. Demo file: every credential below is made up."""

DEBUG = False
LOG_LEVEL = "INFO"
DATABASE_URL = "sqlite:///shop.db"

# Storage
AWS_REGION = "eu-central-1"
AWS_ACCESS_KEY_ID = "AKIAQ7DEMO4PYGUARD5X"
AWS_SECRET_ACCESS_KEY = "wJd7Rq2PyGuardDemoOnlyNotARealKey9xT4mZ"
S3_BUCKET = "shop-invoices"

# Uploads
MAX_UPLOAD_MB = 25
ALLOWED_EXTENSIONS = {"png", "jpg", "pdf"}
