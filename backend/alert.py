import os
import smtplib
import threading
from email.message import EmailMessage

# Add or remove friends here
FRIENDS = [
    os.environ.get("FRIEND_EMAIL", "friend@example.com"),
]


def _send():
    try:
        sender = os.environ["ALERT_EMAIL"]
        password = os.environ["ALERT_PASSWORD"]

        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = ", ".join([sender] + FRIENDS)
        msg["Subject"] = "Security alert: possible eavesdropper detected"
        msg.set_content(
            "This is a test alert from my security simulator project.\n\n"
            "Someone may be trying to intercept your information. "
            "The session was blocked and the message was not delivered."
        )

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender, password)
            server.send_message(msg)
        print("Alert email sent")
    except Exception as error:
        print("Alert email failed:", repr(error))


def send_alert():
    threading.Thread(target=_send).start()
def _send_text(text):
    try:
        sender = os.environ["ALERT_EMAIL"]
        password = os.environ["ALERT_PASSWORD"]

        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = os.environ.get("FRIEND_EMAIL", "friend@example.com")        msg["Subject"] = "Message from my secure messaging project"
        msg.set_content(text)

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender, password)
            server.send_message(msg)
        print("Message email sent")
    except Exception as error:
        print("Message email failed:", repr(error))

def send_to_friend(text):
    threading.Thread(target=_send_text, args=(text,)).start()