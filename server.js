import express from "express";
import mongoose from "mongoose";
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import { v4 as uuidv4 } from "uuid";
import path from "path";
import { fileURLToPath } from "url";

import User from "./models/User.js";
import AuthCode from "./models/AuthCode.js";
import RefreshToken from "./models/RefreshToken.js";

dotenv.config();
const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.set("views", path.join(__dirname, "views"));
app.set("view engine", "ejs");

mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
}).then(() => console.log("MongoDB connected"));

// ---------- REGISTER ----------
app.get("/register", (req, res) => res.render("register"));
app.post("/register", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = new User({ email, password });
    await user.save();
    res.send("User registered. <a href='/login'>Login</a>");
  } catch (err) {
    res.send("Error: " + err.message);
  }
});

// ---------- LOGIN ----------
app.get("/login", (req, res) => {
  const { client_id, response_type, redirect_uri, state } = req.query;
  res.render("login", { client_id, redirect_uri, state });
});

app.post("/login", async (req, res) => {
  const { email, password, redirect_uri, state } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.send("User not found");
  const match = await user.comparePassword(password);
  if (!match) return res.send("Wrong password");

  // Generate auth code
  const code = uuidv4();
  await AuthCode.create({ code, userId: user._id, expiresAt: new Date(Date.now() + 5 * 60 * 1000) });

  res.redirect(`${redirect_uri}?code=${code}&state=${state}`);
});

// ---------- TOKEN ENDPOINT ----------
app.post("/token", async (req, res) => {
  const { grant_type, code, refresh_token } = req.body;

  if (grant_type === "authorization_code") {
    const authCode = await AuthCode.findOne({ code });
    if (!authCode || authCode.expiresAt < new Date()) return res.status(400).json({ error: "invalid_grant" });

    // Create JWT
    const accessToken = jwt.sign({ userId: authCode.userId }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRE });

    // Optional: generate refresh token
    const rToken = uuidv4();
    await RefreshToken.create({ token: rToken, userId: authCode.userId, expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000) });

    await authCode.deleteOne();

    return res.json({ access_token: accessToken, token_type: "bearer", expires_in: 3600, refresh_token: rToken });
  }

  if (grant_type === "refresh_token") {
    const stored = await RefreshToken.findOne({ token: refresh_token });
    if (!stored || stored.expiresAt < new Date()) return res.status(400).json({ error: "invalid_grant" });

    const accessToken = jwt.sign({ userId: stored.userId }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRE });
    return res.json({ access_token: accessToken, token_type: "bearer", expires_in: 3600 });
  }

  return res.status(400).json({ error: "unsupported_grant_type" });
});

// ---------- START SERVER ----------
app.listen(process.env.PORT, () => console.log(`OAuth server running on port ${process.env.PORT}`));



//mohammedotalla_db_user
//Pvb6LzPSGBxGd1tA
//mongodb+srv://mohammedotalla_db_user:Pvb6LzPSGBxGd1tA@authusers.jw2aibp.mongodb.net/
//mongodb+srv://<db_username>:<db_password>@authusers.jw2aibp.mongodb.net/