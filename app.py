from flask import Flask
import os

app = Flask(__name__)

# INTENTIONAL SECURITY FLAW: Hardcoded cloud credentials for scanner detection
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUptCYEKEY/7qXBExAMIPLpXNOTREALKEY"

@app.route("/")
def home():
    return "Secure Enterprise Application Portal v1.0"

if __name__ == "__main__":
    # INTENTIONAL SECURITY FLAW: Running a web server with debug production exposure
    app.run(debug=True, host="0.0.0.0", port=5000)
