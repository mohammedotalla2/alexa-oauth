import mongoose from "mongoose";

const authCodeSchema = new mongoose.Schema({
  code: String,
  userId: mongoose.Schema.Types.ObjectId,
  expiresAt: Date,
});

export default mongoose.model("AuthCode", authCodeSchema);
