const express = require("express");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const bodyParser = require('body-parser');
const { createSecretKey } = require("crypto");

const app = express();
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.json());

const users = [{
    "user": "uporabnik",
    "pass": "pass123"
},
{
    "user": "admin",
    "pass": "admin123"
}];

const getPublicKey = () => fs.readFileSync("public.pem", "utf-8");
const getPrivateKey = () => fs.readFileSync("private.pem", "utf-8");

// ========================================
// 1. ALG: NONE VULNERABILITY
// ========================================
app.get("/none", (req, res) => {
    const token = (req.headers.authorization || "").startsWith("Bearer ")
        ? req.headers.authorization.slice(7)
        : null;
    console.log(token)
    try {
        const decoded = jwt.verify(token, null, {
            algorithms: ["none", "RS256","HS256"]
        });
        console.log(decoded);
        if (decoded.username == "admin") {
            res.json({ message: "Admin access granted (none)", user: decoded });
        } else {
            res.status(401).send("Wrong user");
        }
    } catch (e) {
        console.log(e);
        res.status(401).send("Invalid token");
    }
});

// ========================================
// 2. DECODE WITHOUT VERIFY
// ========================================
app.get("/decode", (req, res) => {
    const token = (req.headers.authorization || "").startsWith("Bearer ")
        ? req.headers.authorization.slice(7)
        : null;

    try {
        const decoded = jwt.decode(token);
        
        // verify signature when provided
        if (jwt.decode(token, { complete: true }).signature.length > 0) {
            var verified = jwt.verify(token, getPublicKey(), { complete: true });
        }
        // else ignore signature completely and continue

        console.log("Signature: " + (verified ?? decoded).signature);

        if (decoded.username === "admin") {
            res.json({ message: "Admin access granted (decode)", user: decoded });
        } else {
            res.json({ message: "User access", user: decoded });
        }
    } catch (e) {
        console.log(e)
        res.status(400).send("Error");
    }
});

// ========================================
// 3. ALGORITHM CONFUSION
// ========================================
//
app.get("/confusion", (req, res) => {
    const token = (req.headers.authorization || "").startsWith("Bearer ")
        ? req.headers.authorization.slice(7)
        : null;

    try {
        let decoded = jwt.decode(token, { complete: true });
        console.log("Alg: " + decoded.header.alg);
        decoded = jwt.verify(
            token,
            decoded.header.alg === "HS256" ? createSecretKey(getPublicKey()) : getPublicKey(),
            { algorithms: ["HS256", "RS256"], complete: true }
        );
        console.log(decoded);
        decoded = decoded.payload;

        if (decoded.username == "admin") {
            res.json({ message: "Admin access granted (confusion)", user: decoded });
        } else {
            res.status(401).send("Wrong user");
        }
    } catch (e) {
        console.log(e);
        res.status(401).send("Invalid token");
    }
});

// ========================================
// 4. KID INJECTION
// ========================================
function getKey(kid) {
    // NEVARNO: bere datoteko direktno iz kid
    return fs.readFileSync(kid, 'utf8');
}

app.get("/kid", (req, res) => {
    const token = (req.headers.authorization || "").startsWith("Bearer ")
        ? req.headers.authorization.slice(7)
        : null;
    console.log(token)
    jwt.verify(token, (header, callback) => {
        const key = getKey(header.kid);
        console.log(key);
        callback(null, key);
    }, {
        algorithms: ["RS256", "HS256"]
    },(err, decoded) => {
        if (err) {
            console.log(err);
            res.status(401).send("Invalid token");
            return;
        }
        if (decoded.username === "admin") {
            res.json({ message: "Admin access granted (kid)", user: decoded });
        } else {
            res.status(401).send("Wrong user");
        }
    });
});

app.post("/jwt", (req, res) => {
    const jwtbody = req.body;
    if (users.some(user => user.user === jwtbody.username && user.pass === jwtbody.password)) {
        const token = jwt.sign(jwtbody, getPrivateKey(), {
            algorithm: "RS256",
            header: {
                kid: "public.pem"
            }
        });

        res.setHeader("Authorization", `Bearer ${token}`);
        res.json({
            message: "Login successful",
            token
        });
    } else {
        res.status(401).send("Invalid credentials");
    }
});

app.get("/", (req, res) => {
    res.sendFile('index.html', { root: __dirname });
});

app.get("/public.pem", (req, res) => {
    res.header("content-type", "text/plain");
    res.sendFile("public.pem", { root: __dirname });
});

app.get("/protected", (req, res) => {
    const authorizationHeader = req.headers.authorization || "";
    const token = authorizationHeader.startsWith("Bearer ")
        ? authorizationHeader.slice(7)
        : null;

    if (!token) {
        return res.status(401).send("No authorization token provided");
    }

    try {
        const decoded = jwt.verify(token, getPublicKey(), { algorithms: ["RS256"] });
        res.json({ message: "Access granted", user: decoded });
    } catch (e) {
        res.status(401).send("Invalid token");
    }
});

app.listen(3000, () => {
    console.log("Vulnerable app running on http://localhost:3000");
});