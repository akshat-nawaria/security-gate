import os

# Read from the server's environment only. The app refuses to start without them.
RAZORPAY_KEY_ID = os.environ["RAZORPAY_KEY_ID"]
RAZORPAY_KEY_SECRET = os.environ["RAZORPAY_KEY_SECRET"]

JWT_SECRET = os.environ["JWT_SECRET"]
JWT_ALGORITHM = "HS256"
OPENAI_MODEL = "gpt-4o-mini"
FRONTEND_ORIGIN = os.environ.get("FRONTEND_ORIGIN", "https://vulncart.example")
