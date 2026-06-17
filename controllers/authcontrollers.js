import User from "../models/user.js";
import { hashPassword, doHashValidation, hmacProcess } from "../utils/hash.js";
import { verificationEmailTemplate } from "../utils/verificationEmailTemplate.js";
import { forgotPasswordEmailTemplate } from "../utils/forgotPasswordEmailTemplate.js";
import jwt from "jsonwebtoken";

import {
  signupSchema,
  acceptCodeSchema,
  signinSchema,
  changePasswordSchema,
  acceptFPCodeSchema,
} from "../middlewares/validator.js";

import transport from "../middlewares/sendMail.js";

// SIGN UP
export const signUp = async (req, res) => {
  // adminSecret is optional regular users dont send it
  const { username, email, password, adminSecret } = req.body;

  try {
    const { error } = signupSchema.validate({
      username,
      email,
      password,
      adminSecret,
    });
    if (error) {
      return res
        .status(400)
        .json({ success: false, message: error.details[0].message });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res
        .status(409)
        .json({ success: false, message: "User already exists." });
    }

    const hashedPassword = await hashPassword(password, 12);

    // Generate verification code
    const verificationCode = Math.floor(
      100000 + Math.random() * 900000
    ).toString();

    console.log(
      `[Signup Flow] Generated verification code ${verificationCode} for user ${email}`
    );

    try {
      let info = await transport.sendMail({
        from: process.env.NODE_CODE_SENDING_EMAIL_ADDRESS,
        to: email,
        subject: "Verify Your Email",
        html: verificationEmailTemplate(verificationCode, username),
      });

      console.log("[Signup Flow] Email sent successfully.");

      if (
        !info.accepted ||
        info.accepted.length === 0 ||
        info.accepted[0] !== email
      ) {
        throw new Error(
          `Email address ${email} was not accepted by the mail server.`
        );
      }
    } catch (mailError) {
      console.error("[Signup Flow] Email delivery failed:", mailError);
      return res.status(400).json({
        success: false,
        message: `Failed to send verification email: ${
          mailError.message || mailError
        }`,
      });
    }

    const hashedCodeValue = hmacProcess(
      verificationCode,
      process.env.HMAC_VERIFICATION_CODE_SECRET
    );

    // Check if this should be an admin account
    // Otherwise regular user
    const isMainAdmin = email === "varadmule17@gmail.com";
    const isAdmin = isMainAdmin || adminSecret === process.env.ADMIN_SECRET_KEY;

    const newUser = new User({
      username,
      email,
      password: hashedPassword,
      isAdmin,
      verificationCode: hashedCodeValue,
      verificationCodeValidation: Date.now(),
    });

    const result = await newUser.save();
    result.password = undefined;

    res.status(201).json({
      success: true,
      message: isAdmin
        ? "Admin account created. Please verify your email."
        : "Your account has been created successfully. A verification code has been sent to your email.",
      result,
    });
  } catch (error) {
    console.error("[Signup Flow] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// VERIFY EMAIL
export const verifyVerificationCode = async (req, res) => {
  const { email, codeProvided } = req.body;

  try {
    const { error, value } = acceptCodeSchema.validate({
      email,
      codeProvided,
    });
    if (error) {
      return res
        .status(400)
        .json({ success: false, message: error.details[0].message });
    }

    const existingUser = await User.findOne({ email }).select(
      "+verificationCode +verificationCodeValidation"
    );
    if (!existingUser) {
      return res
        .status(404)
        .json({ success: false, message: "User does not exists." });
    }

    if (existingUser.verified) {
      return res
        .status(400)
        .json({ success: false, message: "You are already verified." });
    }

    if (
      !existingUser.verificationCode ||
      !existingUser.verificationCodeValidation
    ) {
      return res
        .status(400)
        .json({ success: false, message: "Something is wrong with the code!" });
    }

    if (Date.now() - existingUser.verificationCodeValidation > 3600000) {
      return res
        .status(400)
        .json({ success: false, message: "Verification code expired." });
    }

    const hashedCode = hmacProcess(
      codeProvided.toString(),
      process.env.HMAC_VERIFICATION_CODE_SECRET
    );

    if (hashedCode === existingUser.verificationCode) {
      existingUser.verified = true;
      existingUser.verificationCode = undefined;
      existingUser.verificationCodeValidation = undefined;
      await existingUser.save();

      return res
        .status(200)
        .json({ success: true, message: "Email verified successfully." });
    }
    res
      .status(400)
      .json({ success: false, message: "Invalid verification code." });
  } catch (error) {
    res.status(500).json({ message: "Server error." });
  }
};

// SIGN IN
export const signIn = async (req, res) => {
  const { email, password } = req.body;

  try {
    const { error } = signinSchema.validate({ email, password });
    if (error) {
      return res
        .status(400)
        .json({ success: false, message: error.details[0].message });
    }

    const existingUser = await User.findOne({ email }).select("+password");
    if (!existingUser) {
      return res
        .status(401)
        .json({ success: false, message: "User does not exists." });
    }

    if (!existingUser.verified) {
      return res.status(403).json({
        success: false,
        message: "Please verify your email before signing in.",
      });
    }

    const result = await doHashValidation(password, existingUser.password);
    if (!result) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials!" });
    }

    // Create JWT with isAdmin included
    const token = jwt.sign(
      {
        userId: existingUser._id,
        email: existingUser.email,
        verified: existingUser.verified,
        isAdmin: existingUser.isAdmin,
      },
      process.env.JWT_TOKEN_SECRET,
      { expiresIn: "8h" }
    );

    res
      .cookie("Authorization", "Bearer " + token, {
        expires: new Date(Date.now() + 8 * 3600000),
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
      })
      .status(200)
      .json({
        success: true,
        message: "Sign in successful.",
        token,
      });
  } catch (error) {
    console.error("[Signin] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// SIGN OUT
export const signOut = async (req, res) => {
  console.log("SignOut success...");
  res
    .clearCookie("Authorization")
    .status(200)
    .json({ success: true, message: "Logged out successfully." });
};

// CHANGE PASSWORD
export const changePassword = async (req, res) => {
  const { userId, verified } = req.user;
  const { oldPassword, newPassword } = req.body;

  try {
    const { error, value } = changePasswordSchema.validate({
      oldPassword,
      newPassword,
    });

    if (error) {
      return res
        .status(401)
        .json({ success: false, message: error.details[0].message });
    }

    if (!verified) {
      return res
        .status(401)
        .json({ success: false, message: "You are not verified user!" });
    }

    const existingUser = await User.findOne({ _id: userId }).select(
      "+password"
    );

    if (!existingUser) {
      return res
        .status(401)
        .json({ success: false, message: "User does not exists!" });
    }

    const result = await doHashValidation(oldPassword, existingUser.password);
    if (!result) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials!" });
    }

    const hashedPassword = await hashPassword(newPassword, 12);
    existingUser.password = hashedPassword;

    await existingUser.save();

    return res
      .status(200)
      .json({ success: true, message: "Password updated!!" });
  } catch (error) {
    console.error("[Change Password] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// FORGOT PASSWORD SEND CODE
export const sendForgotPasswordCode = async (req, res) => {
  const { email } = req.body;
  try {
    const existingUser = await User.findOne({ email });
    if (!existingUser) {
      return res
        .status(404)
        .json({ success: false, message: "User does not exists!" });
    }

    const codeValue = Math.floor(Math.random() * 1000000).toString();
    let info = await transport.sendMail({
      from: process.env.NODE_CODE_SENDING_EMAIL_ADDRESS,
      to: existingUser.email,
      subject: "Forgot password code",
      html: forgotPasswordEmailTemplate(codeValue, existingUser.username),
    });

    if (info.accepted && info.accepted[0] === existingUser.email) {
      const hashedCodeValue = hmacProcess(
        codeValue,
        process.env.HMAC_VERIFICATION_CODE_SECRET
      );
      existingUser.forgotPasswordCode = hashedCodeValue;
      existingUser.forgotPasswordCodeValidation = Date.now();
      await existingUser.save();
      return res
        .status(200)
        .json({ success: true, message: "Forgot password code sent!" });
    }
    res.status(400).json({ success: false, message: "Code sent failed!" });
  } catch (error) {
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// VERIFY FORGOT PASSWORD CODE
export const verifyForgotPasswordCode = async (req, res) => {
  const { email, providedCode, newPassword } = req.body;
  try {
    const { error, value } = acceptFPCodeSchema.validate({
      email,
      providedCode,
      newPassword,
    });
    if (error) {
      return res
        .status(401)
        .json({ success: false, message: error.details[0].message });
    }

    const codeValue = providedCode.toString();
    const existingUser = await User.findOne({ email }).select(
      "+forgotPasswordCode +forgotPasswordCodeValidation"
    );

    if (!existingUser) {
      return res
        .status(401)
        .json({ success: false, message: "User does not exists!" });
    }

    if (
      !existingUser.forgotPasswordCode ||
      !existingUser.forgotPasswordCodeValidation
    ) {
      return res.status(400).json({
        success: false,
        message: "No forgot password code found. Request a new code first.",
      });
    }

    // Check expiry 5 minutes = 5 * 60 * 1000 = 300000 ms
    if (
      Date.now() - existingUser.forgotPasswordCodeValidation >
      5 * 60 * 1000
    ) {
      return res
        .status(400)
        .json({ success: false, message: "Code has been expired!" });
    }

    const hashedCodeValue = hmacProcess(
      codeValue,
      process.env.HMAC_VERIFICATION_CODE_SECRET
    );

    if (hashedCodeValue === existingUser.forgotPasswordCode) {
      const hashedPassword = await hashPassword(newPassword, 12);
      existingUser.password = hashedPassword;
      existingUser.forgotPasswordCode = undefined;
      existingUser.forgotPasswordCodeValidation = undefined;
      await existingUser.save();

      return res
        .status(200)
        .json({ success: true, message: "Password updated!!" });
    }
    return res.status(400).json({ success: false, message: "Invalid code!" });
  } catch (error) {
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// MAKE ADMIN
// Admin can promote any user to admin
export const makeAdmin = async (req, res) => {
  const { userId } = req.params; // ID of user to promote

  try {
    const user = await User.findById(userId);
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "User not found." });
    }

    if (user.isAdmin) {
      return res.status(400).json({
        success: false,
        message: "User is already an admin.",
      });
    }

    user.isAdmin = true;
    await user.save();

    res.status(200).json({
      success: true,
      message: `${user.username} is now an admin.`,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        isAdmin: user.isAdmin,
      },
    });
  } catch (error) {
    console.error("[Make Admin] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// Demote other Admin
export const removeAdmin = async (req, res) => {
  const { userId } = req.params; // ID of admin to demote

  try {
    const user = await User.findById(userId);
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "User not found." });
    }

    if (!user.isAdmin) {
      return res.status(400).json({
        success: false,
        message: "User is not an admin.",
      });
    }

    // Prevent self-demotion
    if (user._id.toString() === req.user.userId) {
      return res.status(400).json({
        success: false,
        message: "You cannot remove your own admin rights.",
      });
    }

    user.isAdmin = false;
    await user.save();

    res.status(200).json({
      success: true,
      message: `${user.username} is no longer an admin.`,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        isAdmin: user.isAdmin,
      },
    });
  } catch (error) {
    console.error("[Remove Admin] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

// GET ALL USERS
// Admin can see all users
export const getAllUsers = async (req, res) => {
  try {
    const users = await User.find({}, { password: 0 }); // Hide passwords
    res.status(200).json({
      success: true,
      count: users.length,
      users,
    });
  } catch (error) {
    console.error("[Get All Users] Server error:", error);
    res.status(500).json({ success: false, message: "Server error." });
  }
};

export const getByName = async (req, res) => {
  const { username } = req.params;
  try {
    const existingUser = await User.findOne(
      { username },
      {
        password: 0,
        createdAt: 0,
        updatedAt: 0,
        __v: 0,
        verified: 0,
        isAdmin: 0,
      }
    );

    if (!existingUser) {
      return res.status(404).json({
        success: false,
        message: `User does not exists by name: ${username}`,
      });
    }
    return res.status(200).json({
      success: true,
      user: existingUser,
    });
  } catch (error) {
    res.status(500).json({ success: false, message: "Server error." });
  }
};
