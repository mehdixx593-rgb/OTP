
// ============================================
// 1. LOAD ENVIRONMENT VARIABLES
// ============================================

require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const { execFile } = require("child_process");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { parsePhoneNumberFromString } =
    require("libphonenumber-js/max");


// ============================================
// 2. CONFIGURATION
// ============================================

const SECRET = process.env.SMS_TOKEN;
const OTP_PEPPER = process.env.OTP_PEPPER;

const HOST = process.env.SMS_HOST || "127.0.0.1";
const PORT = Number(process.env.SMS_PORT) || 5000;
const SMS_BIN = process.env.TERMUX_SMS_BIN || "termux-sms-send";

if (!SECRET || SECRET.length < 32) {
    throw new Error("SMS_TOKEN is missing or too short.");
}

if (!OTP_PEPPER || OTP_PEPPER.length < 32) {
    throw new Error("OTP_PEPPER is missing or too short.");
}

const app = express();

app.disable("x-powered-by");


// ============================================
// 3. MIDDLEWARE
// ============================================

app.use(helmet());

app.use(express.json({
    limit: "1kb"
}));

// Prevent caching of authentication responses
app.use((req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
});


// ============================================
// 4. RATE LIMITING
// ============================================

const requestLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false
});

const sendLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false
});

const verifyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false
});


// ============================================
// 5. API TOKEN AUTHENTICATION
// ============================================

function safeEqual(a, b) {

    if (typeof a !== "string" ||
        typeof b !== "string") {
        return false;
    }

    const x = Buffer.from(a);
    const y = Buffer.from(b);

    return x.length === y.length &&
        crypto.timingSafeEqual(x, y);
}

function authenticate(req, res, next) {

    const token = req.get("x-secure-token");

    if (!safeEqual(token, SECRET)) {

        console.warn("[SECURITY] Unauthorized request");

        return res.status(401).json({
            success: false,
            error: "Unauthorized"
        });
    }

    next();
}


// ============================================
// 6. PHONE NUMBER VALIDATION
// ============================================

function cleanPhone(input) {

    if (
        typeof input !== "string" ||
        input.length > 30
    ) {
        return null;
    }

    if (!/^[0-9+ ().-]+$/.test(input)) {
        return null;
    }

    const phone = parsePhoneNumberFromString(
        input,
        "ET"
    );

    if (!phone || !phone.isValid()) {
        return null;
    }

    if (
        phone.country !== "ET" ||
        phone.getType() !== "MOBILE"
    ) {
        return null;
    }

    return phone.number;
}


// ============================================
// 7. OTP STORAGE
// ============================================

// Temporary in-memory storage.
// Replace with Redis for production.

const challenges = new Map();
const phoneCooldowns = new Map();

const OTP_EXPIRY = 5 * 60 * 1000;
const RESEND_COOLDOWN = 60 * 1000;
const MAX_ATTEMPTS = 5;
const MAX_PENDING = 5000;


// ============================================
// 8. OTP GENERATION AND HASHING
// ============================================

function generateOTP() {

    return String(
        crypto.randomInt(100000, 1000000)
    );
}

function hashOTP(challengeId, code) {

    return crypto
        .createHmac("sha256", OTP_PEPPER)
        .update(`${challengeId}:${code}`)
        .digest("hex");
}


// ============================================
// 9. CLEAN EXPIRED DATA
// ============================================

const cleanupTimer = setInterval(() => {

    const now = Date.now();

    for (const [id, challenge] of challenges) {

        if (now >= challenge.expiresAt) {
            challenges.delete(id);
        }
    }

    for (const [phone, expiry] of phoneCooldowns) {

        if (now >= expiry) {
            phoneCooldowns.delete(phone);
        }
    }

}, 60 * 1000);

cleanupTimer.unref();


// ============================================
// 10. SEND OTP ENDPOINT
// ============================================

app.post(
    "/send-sms",
    requestLimiter,
    authenticate,
    sendLimiter,
    (req, res) => {

        const to = cleanPhone(req.body?.to);

        if (!to) {

            return res.status(400).json({
                success: false,
                error: "Invalid Ethiopian mobile number."
            });
        }

        // Check storage capacity

        if (challenges.size >= MAX_PENDING) {

            return res.status(503).json({
                success: false,
                error: "Service temporarily unavailable."
            });
        }

        // Check resend cooldown

        const cooldown = phoneCooldowns.get(to);

        if (cooldown && Date.now() < cooldown) {

            return res.status(429).json({
                success: false,
                error: "Please wait before requesting another OTP."
            });
        }

        // Generate OTP and challenge ID

        const code = generateOTP();
        const challengeId = crypto.randomUUID();

        // Hash OTP

        const hashedCode = hashOTP(
            challengeId,
            code
        );

        const expiresAt = Date.now() + OTP_EXPIRY;

        // Store challenge

        challenges.set(challengeId, {
            phone: to,
            hashedCode,
            expiresAt,
            attempts: MAX_ATTEMPTS
        });

        // Start cooldown

        phoneCooldowns.set(
            to,
            Date.now() + RESEND_COOLDOWN
        );

        // Server controls the SMS content

        const message =
            `Your verification code is ${code}. ` +
            "It expires in 5 minutes. Do not share it.";

        // Send using Termux API

        execFile(
            SMS_BIN,
            ["-n", to, message],
            {
                timeout: 15000,
                maxBuffer: 1024 * 1024,
                windowsHide: true
            },
            (err) => {

                if (err) {

                    challenges.delete(challengeId);
                    phoneCooldowns.delete(to);

                    console.error(
                        "[SMS ERROR]",
                        err.message
                    );

                    return res.status(502).json({
                        success: false,
                        error: "SMS sending failed."
                    });
                }

                console.log("[SMS] Command completed.");

                return res.status(202).json({
                    success: true,
                    message: "OTP sending command completed.",
                    challengeId
                });
            }
        );
    }
);


// ============================================
// 11. VERIFY OTP ENDPOINT
// ============================================

app.post(
    "/verify-otp",
    requestLimiter,
    authenticate,
    verifyLimiter,
    (req, res) => {

        const { challengeId, code } = req.body || {};

        // Validate request structure

        if (
            typeof challengeId !== "string" ||
            !/^[0-9a-f-]{36}$/i.test(challengeId) ||
            typeof code !== "string" ||
            !/^\d{6}$/.test(code)
        ) {

            return res.status(400).json({
                success: false,
                error: "Invalid verification request."
            });
        }

        // Find challenge

        const challenge = challenges.get(challengeId);

        if (!challenge) {

            return res.status(400).json({
                success: false,
                error: "Invalid or expired OTP."
            });
        }

        // Check expiration

        if (Date.now() >= challenge.expiresAt) {

            challenges.delete(challengeId);

            return res.status(400).json({
                success: false,
                error: "OTP expired."
            });
        }

        // Hash submitted code

        const submittedHash = hashOTP(
            challengeId,
            code
        );

        // Compare hashes

        if (!safeEqual(
            submittedHash,
            challenge.hashedCode
        )) {

            challenge.attempts--;

            if (challenge.attempts <= 0) {
                challenges.delete(challengeId);
            }

            return res.status(400).json({
                success: false,
                error: "Incorrect OTP."
            });
        }

        // OTP is correct: consume it

        challenges.delete(challengeId);

        console.log("[OTP] Verification successful.");

        return res.json({
            success: true,
            verified: true,
            message: "Phone verification successful."
        });
    }
);


// ============================================
// 12. ERROR HANDLING
// ============================================

app.use((err, req, res, next) => {

    console.error("[SERVER ERROR]", err.message);

    if (res.headersSent) {
        return next(err);
    }

    if (err.type === "entity.too.large") {

        return res.status(413).json({
            success: false,
            error: "Request body too large."
        });
    }

    if (err.type === "entity.parse.failed") {

        return res.status(400).json({
            success: false,
            error: "Invalid JSON."
        });
    }

    return res.status(500).json({
        success: false,
        error: "Internal server error."
    });
});


// ============================================
// 13. START SERVER
// ============================================

const server = app.listen(PORT, HOST, () => {

    console.log(
        `SMS gateway running at ${HOST}:${PORT}`
    );
});

process.on("SIGTERM", () => {

    clearInterval(cleanupTimer);

    server.close(() => {
        console.log("SMS gateway stopped.");
        process.exit(0);
    });
});

