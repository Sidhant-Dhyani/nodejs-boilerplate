const httpStatus = require("http-status");
const catchAsync = require("../utils/catchAsync");
const {
  authService,
  userService,
  tokenService,
  emailService,
} = require("../services");
const { tokenTypes } = require("../config/tokens");
const ApiError = require("../utils/ApiError");
const logger = require("../config/logger");

const initialRegistration = catchAsync(async (req, res) => {
  const user = await userService.createUser(req.body);
  const verificationEmailToken = await tokenService.generateVerifyEmailToken(
    user
  );
  try {
    await emailService.sendVerificationEmail(
      user.email,
      verificationEmailToken
    );
  } catch (error) {
    logger.error("Error Sending Verification Email", error);
  }
  res.send({
    message: "Email verification sent successfully!!",
  });
});

const register = catchAsync(async (req, res) => {
  const { body } = req;
  const tokenDoc = await tokenService.verifyToken(
    body.token,
    tokenTypes.VERIFY_EMAIL
  );
  const tokenUser = await userService.getUserById(tokenDoc.user);
  if (!tokenUser) {
    throw new ApiError(httpStatus.NOT_FOUND, "User not found");
  }
  if (tokenUser.email != body.email) {
    throw new ApiError(
      httpStatus.BAD_REQUEST,
      "Please Provide Correct Email!!"
    );
  }
  if (tokenUser.isEmailVerified) {
    throw new ApiError(httpStatus.BAD_REQUEST, "User Already Present.");
  }
  await tokenDoc.deleteOne();
  delete body.token;
  const userObj = {
    email: body.email,
    password: body.password,
    name: body.name,
    isEmailVerified: true,
  };
  const user = await userService.updateUserById(tokenDoc.user, { ...userObj });
  const tokens = await tokenService.generateAuthTokens(user);
  res.status(httpStatus.CREATED).send({ user, tokens });
});

const login = catchAsync(async (req, res) => {
  const { email, password } = req.body;
  const user = await authService.loginUserWithEmailAndPassword(email, password);
  const tokens = await tokenService.generateAuthTokens(user);
  res.send({ user, tokens });
});

const logout = catchAsync(async (req, res) => {
  await authService.logout(req.body.refreshToken);
  res.status(httpStatus.NO_CONTENT).send();
});

const refreshTokens = catchAsync(async (req, res) => {
  const tokens = await authService.refreshAuth(req.body.refreshToken);
  res.send({ ...tokens });
});

const forgotPassword = catchAsync(async (req, res) => {
  const resetPasswordToken = await tokenService.generateResetPasswordToken(
    req.body.email
  );
  await emailService.sendResetPasswordEmail(req.body.email, resetPasswordToken);
  res.status(httpStatus.NO_CONTENT).send();
});

const resetPassword = catchAsync(async (req, res) => {
  await authService.resetPassword(req.query.token, req.body.password);
  res.status(httpStatus.NO_CONTENT).send();
});

const sendVerificationEmail = catchAsync(async (req, res) => {
  const verifyEmailToken = await tokenService.generateVerifyEmailToken(
    req.user
  );
  await emailService.sendVerificationEmail(req.user.email, verifyEmailToken);
  res.status(httpStatus.NO_CONTENT).send();
});

const verifyEmail = catchAsync(async (req, res) => {
  await authService.verifyEmail(req.query.token);
  res.status(httpStatus.NO_CONTENT).send();
});

module.exports = {
  initialRegistration,
  register,
  login,
  logout,
  refreshTokens,
  forgotPassword,
  resetPassword,
  sendVerificationEmail,
  verifyEmail,
};
