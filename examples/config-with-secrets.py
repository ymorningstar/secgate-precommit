# Synthetic fixture. AWS's own documented example key is used verbatim; other
# provider tokens are assembled at runtime so no live-shaped literal exists.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SLACK_TOKEN = "xoxb-" + "0000" * 6 + "-placeholder"
STRIPE = "sk" + "_live_" + "0" * 24
DATABASE_URL = "postgres://admin:" + "s3cr3tP4ss" + "@db.internal:5432/app"
API_KEY = "f3a9c81be2d74a0e9c6b5d4f3a2e1b0c"  # high-entropy assignment
SAFE_EXAMPLE = "changeme"  # placeholder, must not be flagged
REQUEST_ID = "123e4567-e89b-12d3-a456-426614174000"  # UUID, not a secret
