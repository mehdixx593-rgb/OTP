# OTP
# Termux OTP SMS Gateway

A lightweight Node.js SMS gateway that uses an Android device and its SIM card to send OTP verification messages through Termux:API.

## Features

- Secure six-digit OTP generation.
- Ethiopian phone number validation.
- OTP expiration and verification attempt limits.
- Secure API token authentication.
- Rate limiting and request validation.
- Safe SMS command execution using `execFile()`.

## Requirements

- Android device with an active SIM card.
- Termux and Termux:API installed.
- Node.js.

## Setup

**1. Install required packages**

Inside Termux:

```bash
pkg update && pkg upgrade
pkg install nodejs termux-api openssl
```

**2. Clone the repository**

```bash
git https://github.com/mehdixx593-rgb/OTP.git
cd YOUR-FOLDER_NAME
```

**3. Install dependencies**

```bash
npm install
```

**4. Configure environment variables**

Create a `.env` file:

```bash
nano .env
```

Add:

```env
SMS_TOKEN=YOUR_SECRET_TOKEN
OTP_PEPPER=YOUR_OTP_SECRET

SMS_HOST=127.0.0.1
SMS_PORT=5000

TERMUX_SMS_BIN=termux-sms-send
```

Generate two independent secrets:

```bash
openssl rand -hex 32
```


**5. Start the server**

```bash
node message.js
```

## API Usage

### Send OTP

```http
POST /send-sms
```

```bash
curl -X POST http://127.0.0.1:5000/send-sms \
  -H "Content-Type: application/json" \
  -H "x-secure-token: YOUR_SECRET_TOKEN" \
  -d '{"to":"0912345678"}'
```

### Verify OTP

```http
POST /verify-otp
```

```bash
curl -X POST http://127.0.0.1:5000/verify-otp \
  -H "Content-Type: application/json" \
  -H "x-secure-token: YOUR_SECRET_TOKEN" \
  -d '{"challengeId":"YOUR_CHALLENGE_ID","code":"123456"}'
```

## Security Notes

- Keep the gateway token private.
- Do not expose the gateway directly to the public internet.
- Use HTTPS or a private network for remote communication.
- OTPs stored in memory are lost when the server restarts.
- Successful SMS command execution does not guarantee message delivery.
AND finally u can integrate into your webiste or app for testing otp and other related things.
Thanks for reading ,Don't forget to Contribute!!!
