import express from "express";
import {
  signIn,
  signUp,
  verifyVerificationCode,
  signOut,
  changePassword,
  sendForgotPasswordCode,
  verifyForgotPasswordCode,
  makeAdmin,
  getAllUsers,
  getByName,
} from "../controllers/authcontrollers.js";

import { identifier } from "../middlewares/identification.js";
import { isAdmin } from "../middlewares/isAdmin.js";

const router = express.Router();

router.post("/signup", signUp);
router.patch("/verify-verification-code", verifyVerificationCode);
router.post("/signin", signIn);
router.post("/signout", signOut);
router.patch("/change-password", identifier, changePassword);
router.patch("/send-forgot-password-code", sendForgotPasswordCode);
router.patch("/verify-forgot-password-code", verifyForgotPasswordCode);

// Admin-only routes (login and must be admin)
router.get("/all-users", identifier, isAdmin, getAllUsers);
router.patch("/make-admin/:userId", identifier, isAdmin, makeAdmin);
router.get("/get-by-name/:username", identifier, getByName);

export default router;
