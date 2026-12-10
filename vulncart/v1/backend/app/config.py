import os

# Razorpay (payments)
RAZORPAY_KEY_ID = "rzp_live_Q7cTt1kXbN3vLm"
RAZORPAY_KEY_SECRET = "Xk3vR9pQ2mT7wZ4nB8cL1sYd"

JWT_SECRET = os.getenv("JWT_SECRET", "vulncart-dev-secret")
JWT_ALGORITHM = "HS256"
OPENAI_MODEL = "gpt-4o-mini"
