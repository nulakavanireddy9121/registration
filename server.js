/* ============================================
   Campus Portal server
   Serves the static frontend and the API:
     POST /api/register       Create a student account
     POST /api/login          Student login (creates a session)
     POST /api/logout         End the student session
     GET  /api/me             Current logged-in student + course selections
     POST /api/courses        Save the student's course selections
     POST /api/forgot-password Reset password with email + roll number
     POST /api/admin/login    Admin login (creates an admin session)
     POST /api/admin/logout   End the admin session
     GET  /api/admin/me       Current logged-in admin
     GET  /api/admin/students List students (search, branch, course filters)
     GET  /api/admin/students/:id  One student with full details
   Run with: npm start  (or: node server.js)
   ============================================ */

"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const {
  emailExists,
  rollNumberExists,
  createStudent,
  findStudentByEmail,
  findStudentByEmailAndRoll,
  updatePassword,
  listCourses,
  getStudentCourses,
  setStudentCourses,
  adminExists,
  createAdmin,
  findAdminByEmail,
  createAdminSession,
  findAdminSession,
  deleteAdminSession,
  listStudents,
  getStudentDetail,
  createSession,
  findSessionStudent,
  deleteSession,
  deleteStudentSessions
} = require("./db");

const PORT = Number(process.env.PORT) || 3000;
const HOST = "127.0.0.1";
const PUBLIC_DIR = __dirname;
const MAX_BODY_BYTES = 16 * 1024;

const SESSION_COOKIE = "cp_session";
const ADMIN_COOKIE = "cp_admin";
const SESSION_DAY_MS = 24 * 60 * 60 * 1000;
const SESSION_SHORT_MS = 1 * SESSION_DAY_MS;
const SESSION_REMEMBER_MS = 30 * SESSION_DAY_MS;
const ADMIN_SESSION_MS = 8 * 60 * 60 * 1000;

const DEFAULT_ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@college.edu";
const DEFAULT_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Admin@12345";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon"
};

const SERVER_FILES = new Set(["/server.js", "/db.js", "/package.json", "/package-lock.json"]);

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Courses come from the courses table. Keep client requests to this list.
function courseNames() {
  return listCourses().map((course) => course.name);
}
const YEAR_VALUES = new Set(["1", "2", "3", "4"]);
const BRANCH_VALUES = new Set([
  "Computer Science and Engineering",
  "Information Technology",
  "Electronics and Communication Engineering",
  "Electrical and Electronics Engineering",
  "Mechanical Engineering",
  "Civil Engineering"
]);

// A fixed hash used to keep login timing similar when the email is unknown.
const DUMMY_HASH =
  "scrypt$00000000000000000000000000000000$" + "0".repeat(128);

/* ---------- Password hashing (scrypt) ---------- */

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16);
    const keylen = 64;
    crypto.scrypt(password, salt, keylen, (error, derivedKey) => {
      if (error) return reject(error);
      resolve(`scrypt$${salt.toString("hex")}$${derivedKey.toString("hex")}`);
    });
  });
}

function verifyPassword(password, storedHash) {
  return new Promise((resolve) => {
    try {
      const parts = String(storedHash || "").split("$");
      if (parts.length !== 3 || parts[0] !== "scrypt") return resolve(false);

      const salt = Buffer.from(parts[1], "hex");
      const expected = Buffer.from(parts[2], "hex");
      if (salt.length === 0 || expected.length === 0) return resolve(false);

      crypto.scrypt(password, salt, expected.length, (error, derivedKey) => {
        if (error) return resolve(false);
        if (derivedKey.length !== expected.length) return resolve(false);
        resolve(crypto.timingSafeEqual(derivedKey, expected));
      });
    } catch {
      resolve(false);
    }
  });
}

/* ---------- Session helpers ---------- */

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function parseCookies(req) {
  const cookies = {};
  const header = req.headers.cookie;
  if (!header) return cookies;

  header.split(";").forEach((part) => {
    const index = part.indexOf("=");
    if (index === -1) return;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) return;
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  });
  return cookies;
}

function setSessionCookie(res, token, maxAgeMs, cookieName = SESSION_COOKIE) {
  const maxAgeSeconds = Math.floor(maxAgeMs / 1000);
  res.setHeader(
    "Set-Cookie",
    `${cookieName}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}`
  );
}

function clearSessionCookie(res, cookieName = SESSION_COOKIE) {
  res.setHeader(
    "Set-Cookie",
    `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`
  );
}

function getSessionToken(req) {
  return parseCookies(req)[SESSION_COOKIE] || "";
}

function getAdminSessionToken(req) {
  return parseCookies(req)[ADMIN_COOKIE] || "";
}

function getAuthAdmin(req) {
  const token = getAdminSessionToken(req);
  if (!token) return null;
  return findAdminSession(hashToken(token)) || null;
}

function getAuthStudent(req) {
  const token = getSessionToken(req);
  if (!token) return null;
  const student = findSessionStudent(hashToken(token));
  return student || null;
}

function publicStudent(student) {
  return {
    fullName: student.full_name,
    email: student.email,
    rollNumber: student.roll_number,
    branch: student.branch,
    year: student.year
  };
}

/* ---------- Helpers ---------- */

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, "Cache-Control": "no-store" });
  res.end();
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];

    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(JSON.parse(text || "{}"));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });

    req.on("error", () => reject(new Error("INVALID_JSON")));
  });
}

function cleanText(value) {
  return typeof value === "string" ? value.trim() : "";
}

async function readBodyOrFail(req, res) {
  try {
    return await readJsonBody(req);
  } catch (error) {
    if (error.message === "TOO_LARGE") {
      sendJson(res, 413, { ok: false, message: "Request is too large." });
    } else {
      sendJson(res, 400, { ok: false, message: "Invalid request data." });
    }
    return null;
  }
}

/* ---------- Registration validation ---------- */

function validateRegistration(input) {
  const data = {
    fullName: cleanText(input.fullName).replace(/\s+/g, " "),
    email: cleanText(input.email).toLowerCase(),
    rollNumber: cleanText(input.rollNumber).toUpperCase(),
    branch: cleanText(input.branch),
    year: cleanText(String(input.year ?? "")),
    password: typeof input.password === "string" ? input.password : "",
    confirmPassword: typeof input.confirmPassword === "string" ? input.confirmPassword : ""
  };

  const errors = {};

  if (!data.fullName) {
    errors.fullName = "Full name is required.";
  } else if (data.fullName.length < 2 || data.fullName.length > 100) {
    errors.fullName = "Full name must be between 2 and 100 characters.";
  }

  if (!data.email) {
    errors.email = "College email is required.";
  } else if (data.email.length > 254 || !EMAIL_PATTERN.test(data.email)) {
    errors.email = "Enter a valid email address.";
  }

  if (!data.rollNumber) {
    errors.rollNumber = "Roll number is required.";
  } else if (!/^[A-Z0-9][A-Z0-9\-/]{1,29}$/.test(data.rollNumber)) {
    errors.rollNumber = "Roll number may use letters, numbers, - and / only (2 to 30 characters).";
  }

  if (!data.branch) {
    errors.branch = "Branch is required.";
  } else if (!BRANCH_VALUES.has(data.branch)) {
    errors.branch = "Select a valid branch.";
  }

  if (!data.year) {
    errors.year = "Year of study is required.";
  } else if (!YEAR_VALUES.has(data.year)) {
    errors.year = "Select a valid year of study.";
  }

  if (!data.password) {
    errors.password = "Password is required.";
  } else if (data.password.length < 8) {
    errors.password = "Password must be at least 8 characters.";
  } else if (data.password.length > 128) {
    errors.password = "Password must not be longer than 128 characters.";
  }

  if (!data.confirmPassword) {
    errors.confirmPassword = "Confirm password is required.";
  } else if (data.password !== data.confirmPassword) {
    errors.confirmPassword = "Password and confirm password do not match.";
  }

  return { data, errors };
}

/* ---------- API: POST /api/register ---------- */

async function handleRegister(req, res) {
  const body = await readBodyOrFail(req, res);
  if (!body) return;

  const { data, errors } = validateRegistration(body);

  if (!errors.email && emailExists(data.email)) {
    errors.email = "This email is already registered. Try Student Login instead.";
  }
  if (!errors.rollNumber && rollNumberExists(data.rollNumber)) {
    errors.rollNumber = "This roll number is already registered.";
  }

  if (Object.keys(errors).length > 0) {
    const firstMessage = Object.values(errors)[0];
    return sendJson(res, 409, {
      ok: false,
      message: firstMessage,
      errors
    });
  }

  try {
    const passwordHash = await hashPassword(data.password);

    // Re-check right before insert to reduce the chance of a duplicate.
    if (emailExists(data.email)) {
      return sendJson(res, 409, {
        ok: false,
        message: "This email is already registered. Try Student Login instead.",
        errors: { email: "This email is already registered. Try Student Login instead." }
      });
    }
    if (rollNumberExists(data.rollNumber)) {
      return sendJson(res, 409, {
        ok: false,
        message: "This roll number is already registered.",
        errors: { rollNumber: "This roll number is already registered." }
      });
    }

    createStudent({
      fullName: data.fullName,
      email: data.email,
      rollNumber: data.rollNumber,
      branch: data.branch,
      year: Number(data.year),
      passwordHash
    });

    return sendJson(res, 201, {
      ok: true,
      message: "Registration successful. You can now sign in with your college email and password.",
      student: {
        fullName: data.fullName,
        email: data.email,
        rollNumber: data.rollNumber,
        branch: data.branch,
        year: Number(data.year)
      }
    });
  } catch (error) {
    // Database unique constraint fallback.
    const message = String(error && error.message);
    if (message.includes("UNIQUE") && message.includes("email")) {
      return sendJson(res, 409, {
        ok: false,
        message: "This email is already registered. Try Student Login instead.",
        errors: { email: "This email is already registered. Try Student Login instead." }
      });
    }
    if (message.includes("UNIQUE") && message.includes("roll_number")) {
      return sendJson(res, 409, {
        ok: false,
        message: "This roll number is already registered.",
        errors: { rollNumber: "This roll number is already registered." }
      });
    }
    console.error("Registration failed:", error);
    return sendJson(res, 500, {
      ok: false,
      message: "Registration failed because of a server error. Please try again."
    });
  }
}

/* ---------- API: POST /api/login ---------- */

async function handleLogin(req, res) {
  const body = await readBodyOrFail(req, res);
  if (!body) return;

  const email = cleanText(body.email).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  const remember = Boolean(body.remember);

  if (!email || !password) {
    return sendJson(res, 400, {
      ok: false,
      message: "Enter your college email and password."
    });
  }

  try {
    const student = findStudentByEmail(email);

    // Always run a hash check so the response time does not reveal if the email exists.
    const passwordOk = await verifyPassword(
      password,
      student ? student.password_hash : DUMMY_HASH
    );

    if (!student || !passwordOk) {
      return sendJson(res, 401, {
        ok: false,
        message: "Incorrect email or password. Please check your details and try again."
      });
    }

    const token = crypto.randomBytes(32).toString("hex");
    const maxAgeMs = remember ? SESSION_REMEMBER_MS : SESSION_SHORT_MS;
    createSession(hashToken(token), student.id, Date.now() + maxAgeMs);
    setSessionCookie(res, token, maxAgeMs);

    return sendJson(res, 200, {
      ok: true,
      message: "Login successful.",
      redirect: "/dashboard.html",
      student: publicStudent(student)
    });
  } catch (error) {
    console.error("Login failed:", error);
    return sendJson(res, 500, {
      ok: false,
      message: "Login failed because of a server error. Please try again."
    });
  }
}

/* ---------- API: POST /api/logout ---------- */

function handleLogout(req, res) {
  const token = getSessionToken(req);
  if (token) deleteSession(hashToken(token));
  clearSessionCookie(res);
  sendJson(res, 200, { ok: true, message: "You have been signed out." });
}

/* ---------- API: GET /api/me ---------- */

function handleMe(req, res) {
  const student = getAuthStudent(req);
  if (!student) {
    return sendJson(res, 401, { ok: false, message: "You are not signed in." });
  }
  return sendJson(res, 200, {
    ok: true,
    student: publicStudent(student),
    availableCourses: courseNames(),
    courses: getStudentCourses(student.id)
  });
}

/* ---------- API: POST /api/courses ---------- */

function handleSaveCourses(req, res) {
  const student = getAuthStudent(req);
  if (!student) {
    return sendJson(res, 401, { ok: false, message: "You are not signed in." });
  }

  readJsonBody(req)
    .then((body) => {
      if (!Array.isArray(body.courses)) {
        return sendJson(res, 400, {
          ok: false,
          message: "Select the courses you want to save."
        });
      }

      const allowed = courseNames();
      const selected = [];
      for (const item of body.courses) {
        const name = cleanText(item);
        if (!allowed.includes(name)) {
          return sendJson(res, 400, {
            ok: false,
            message: "Select courses from the available list only."
          });
        }
        if (!selected.includes(name)) selected.push(name);
      }

      setStudentCourses(student.id, selected);

      return sendJson(res, 200, {
        ok: true,
        message: selected.length
          ? "Your course selections are saved."
          : "Your course selections are cleared.",
        courses: selected
      });
    })
    .catch((error) => {
      if (error.message === "TOO_LARGE") {
        return sendJson(res, 413, { ok: false, message: "Request is too large." });
      }
      if (error.message === "INVALID_JSON") {
        return sendJson(res, 400, { ok: false, message: "Invalid request data." });
      }
      console.error("Saving courses failed:", error);
      return sendJson(res, 500, {
        ok: false,
        message: "Could not save your courses because of a server error. Please try again."
      });
    });
}

/* ---------- API: POST /api/forgot-password ---------- */

async function handleForgotPassword(req, res) {
  const body = await readBodyOrFail(req, res);
  if (!body) return;

  const email = cleanText(body.email).toLowerCase();
  const rollNumber = cleanText(body.rollNumber).toUpperCase();
  const password = typeof body.password === "string" ? body.password : "";
  const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";

  const errors = {};

  if (!email) {
    errors.email = "College email is required.";
  } else if (!EMAIL_PATTERN.test(email)) {
    errors.email = "Enter a valid email address.";
  }

  if (!rollNumber) {
    errors.rollNumber = "Roll number is required.";
  }

  if (!password) {
    errors.password = "New password is required.";
  } else if (password.length < 8) {
    errors.password = "Password must be at least 8 characters.";
  } else if (password.length > 128) {
    errors.password = "Password must not be longer than 128 characters.";
  }

  if (!confirmPassword) {
    errors.confirmPassword = "Confirm password is required.";
  } else if (password !== confirmPassword) {
    errors.confirmPassword = "Password and confirm password do not match.";
  }

  if (Object.keys(errors).length === 0) {
    const student = findStudentByEmailAndRoll(email, rollNumber);
    if (!student) {
      errors.email = "No student account matches this email and roll number.";
    }
  }

  if (Object.keys(errors).length > 0) {
    return sendJson(res, 400, {
      ok: false,
      message: Object.values(errors)[0],
      errors
    });
  }

  try {
    const student = findStudentByEmailAndRoll(email, rollNumber);
    const passwordHash = await hashPassword(password);
    updatePassword(student.id, passwordHash);
    // Sign out any old sessions after a password reset.
    deleteStudentSessions(student.id);

    return sendJson(res, 200, {
      ok: true,
      message: "Password reset successful. You can now sign in with your new password."
    });
  } catch (error) {
    console.error("Password reset failed:", error);
    return sendJson(res, 500, {
      ok: false,
      message: "Password reset failed because of a server error. Please try again."
    });
  }
}

/* ---------- API: admin authentication ---------- */

async function handleAdminLogin(req, res) {
  const body = await readBodyOrFail(req, res);
  if (!body) return;

  const email = cleanText(body.email).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";

  if (!email || !password) {
    return sendJson(res, 400, {
      ok: false,
      message: "Enter your admin email and password."
    });
  }

  try {
    const admin = findAdminByEmail(email);
    const passwordOk = await verifyPassword(password, admin ? admin.password_hash : DUMMY_HASH);

    if (!admin || !passwordOk) {
      return sendJson(res, 401, {
        ok: false,
        message: "Incorrect admin email or password. Please check your details and try again."
      });
    }

    const token = crypto.randomBytes(32).toString("hex");
    createAdminSession(hashToken(token), admin.id, Date.now() + ADMIN_SESSION_MS);
    setSessionCookie(res, token, ADMIN_SESSION_MS, ADMIN_COOKIE);

    return sendJson(res, 200, {
      ok: true,
      message: "Admin login successful.",
      redirect: "/admin-dashboard.html",
      admin: { fullName: admin.full_name, email: admin.email }
    });
  } catch (error) {
    console.error("Admin login failed:", error);
    return sendJson(res, 500, {
      ok: false,
      message: "Admin login failed because of a server error. Please try again."
    });
  }
}

function handleAdminLogout(req, res) {
  const token = getAdminSessionToken(req);
  if (token) deleteAdminSession(hashToken(token));
  clearSessionCookie(res, ADMIN_COOKIE);
  sendJson(res, 200, { ok: true, message: "Admin signed out." });
}

function handleAdminMe(req, res) {
  const admin = getAuthAdmin(req);
  if (!admin) {
    return sendJson(res, 401, { ok: false, message: "You are not signed in as an admin." });
  }
  return sendJson(res, 200, {
    ok: true,
    admin: { fullName: admin.full_name, email: admin.email }
  });
}

/* ---------- API: admin students ---------- */

function handleAdminStudents(req, res, url) {
  const admin = getAuthAdmin(req);
  if (!admin) {
    return sendJson(res, 401, { ok: false, message: "You are not signed in as an admin." });
  }

  const students = listStudents({
    search: url.searchParams.get("search") || "",
    branch: url.searchParams.get("branch") || "",
    course: url.searchParams.get("course") || ""
  });

  return sendJson(res, 200, {
    ok: true,
    totalStudents: listStudents({}).length,
    filteredCount: students.length,
    students,
    branches: [...BRANCH_VALUES],
    courses: courseNames()
  });
}

function handleAdminStudentDetail(req, res, studentId) {
  const admin = getAuthAdmin(req);
  if (!admin) {
    return sendJson(res, 401, { ok: false, message: "You are not signed in as an admin." });
  }

  const id = Number(studentId);
  if (!Number.isInteger(id) || id <= 0) {
    return sendJson(res, 404, { ok: false, message: "Student not found." });
  }

  const student = getStudentDetail(id);
  if (!student) {
    return sendJson(res, 404, { ok: false, message: "Student not found." });
  }

  return sendJson(res, 200, { ok: true, student });
}

/* ---------- Default admin seed ---------- */

async function seedDefaultAdmin() {
  if (adminExists()) return;
  const passwordHash = await hashPassword(DEFAULT_ADMIN_PASSWORD);
  createAdmin({ fullName: "College Admin", email: DEFAULT_ADMIN_EMAIL, passwordHash });
  console.log(`Default admin created: ${DEFAULT_ADMIN_EMAIL} / ${DEFAULT_ADMIN_PASSWORD}`);
}

/* ---------- Static files ---------- */

function serveStatic(req, res, pathname) {
  let relative = decodeURIComponent(pathname);
  if (relative === "/") relative = "/index.html";

  const filePath = path.normalize(path.join(PUBLIC_DIR, relative));
  const relativePath = "/" + path.relative(PUBLIC_DIR, filePath).split(path.sep).join("/");
  const hasHiddenPart = path
    .relative(PUBLIC_DIR, filePath)
    .split(path.sep)
    .some((part) => part.startsWith("."));

  // Keep requests inside the project folder and block non-public files.
  if (
    !filePath.startsWith(PUBLIC_DIR + path.sep) ||
    hasHiddenPart ||
    filePath.startsWith(path.join(PUBLIC_DIR, "data") + path.sep) ||
    SERVER_FILES.has(relativePath)
  ) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    return res.end("Not found");
  }

  fs.stat(filePath, (statError, stats) => {
    if (statError || !stats.isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not found");
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Content-Length": stats.size,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store"
    });

    if (req.method === "HEAD") return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
}

/* ---------- Server ---------- */

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || HOST}`);
  const pathname = url.pathname;

  const apiRoutes = {
    "/api/register": { method: "POST", handler: handleRegister },
    "/api/login": { method: "POST", handler: handleLogin },
    "/api/logout": { method: "POST", handler: handleLogout },
    "/api/me": { method: "GET", handler: handleMe },
    "/api/courses": { method: "POST", handler: handleSaveCourses },
    "/api/forgot-password": { method: "POST", handler: handleForgotPassword },
    "/api/admin/login": { method: "POST", handler: handleAdminLogin },
    "/api/admin/logout": { method: "POST", handler: handleAdminLogout },
    "/api/admin/me": { method: "GET", handler: handleAdminMe },
    "/api/admin/students": { method: "GET", handler: (req, res) => handleAdminStudents(req, res, url) }
  };

  if (pathname.startsWith("/api/admin/students/")) {
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      return sendJson(res, 405, { ok: false, message: "Method not allowed." });
    }
    return handleAdminStudentDetail(req, res, pathname.slice("/api/admin/students/".length));
  }

  if (apiRoutes[pathname]) {
    const route = apiRoutes[pathname];
    if (req.method !== route.method) {
      res.setHeader("Allow", route.method);
      return sendJson(res, 405, { ok: false, message: "Method not allowed." });
    }
    return Promise.resolve(route.handler(req, res)).catch((error) => {
      console.error("Unhandled API error:", error);
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, message: "Server error. Please try again." });
      }
    });
  }

  if (pathname.startsWith("/api/")) {
    return sendJson(res, 404, { ok: false, message: "API route not found." });
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8", Allow: "GET, HEAD" });
    return res.end("Method not allowed");
  }

  // Protected pages: only signed-in students can open the dashboard.
  if (pathname === "/dashboard" || pathname === "/dashboard.html") {
    if (!getAuthStudent(req)) {
      return redirect(res, "/student-login.html");
    }
    if (pathname === "/dashboard") {
      return redirect(res, "/dashboard.html");
    }
  }

  // Protected pages: only signed-in admins can open the admin dashboard.
  if (pathname === "/admin-dashboard" || pathname === "/admin-dashboard.html") {
    if (!getAuthAdmin(req)) {
      return redirect(res, "/admin-login.html");
    }
    if (pathname === "/admin-dashboard") {
      return redirect(res, "/admin-dashboard.html");
    }
  }

  serveStatic(req, res, pathname);
});

seedDefaultAdmin()
  .catch((error) => {
    console.error("Could not create the default admin:", error);
  })
  .finally(() => {
    server.listen(PORT, HOST, () => {
      console.log(`Campus Portal running at http://${HOST}:${PORT}`);
    });
  });
