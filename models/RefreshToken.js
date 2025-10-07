import mongoose from "mongoose";

const refreshTokenSchema = new mongoose.Schema({
  token: String,
  userId: mongoose.Schema.Types.ObjectId,
  expiresAt: Date,
});

export default mongoose.model("RefreshToken", refreshTokenSchema);
