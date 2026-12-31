/* ============================================
   Database layer (SQLite via node:sqlite)
   Tables:
     students         Registered student accounts
     courses          Available courses
     student_courses  Course selections of each student
     admins           Administrator accounts
     sessions         Student login sessions
     admin_sessions   Admin login sessions
   ============================================ */

"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const DATA_DIR = path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, "college.db"));

db.exec("PRAGMA journal_mode = WAL;");
db.exec("PRAGMA foreign_keys = ON;");

/* ---------- Schema ---------- */

db.exec(`
  CREATE TABLE IF NOT EXISTS students (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    roll_number   TEXT NOT NULL UNIQUE COLLATE NOCASE,
    branch        TEXT NOT NULL,
    year          INTEGER NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS courses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const seedCourseStmt = db.prepare(
  "INSERT OR IGNORE INTO courses (name, sort_order) VALUES (?, ?)"
);
[
  ["C Programming", 1],
  ["Python", 2],
  ["Java", 3],
  ["Data Structures and Algorithms", 4]
].forEach(([name, order]) => seedCourseStmt.run(name, order));

// Older versions stored the course name as text in student_courses.
// Convert that table to the course_id link before creating it fresh.
const oldCourseColumns = db.prepare("PRAGMA table_info(student_courses)").all();
if (oldCourseColumns.length > 0 && !oldCourseColumns.some((c) => c.name === "course_id")) {
  db.exec("BEGIN");
  try {
    db.exec("ALTER TABLE student_courses RENAME TO student_courses_old");
    db.exec(`
      CREATE TABLE student_courses (
        student_id  INTEGER NOT NULL,
        course_id   INTEGER NOT NULL,
        selected_at TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (student_id, course_id),
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
        FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE
      );
    `);
    db.exec(`
      INSERT OR IGNORE INTO student_courses (student_id, course_id, selected_at)
      SELECT sc.student_id, c.id, sc.selected_at
      FROM student_courses_old sc
      JOIN courses c ON c.name = sc.course COLLATE NOCASE;
    `);
    db.exec("DROP TABLE student_courses_old");
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
} else {
  db.exec(`
    CREATE TABLE IF NOT EXISTS student_courses (
      student_id  INTEGER NOT NULL,
      course_id   INTEGER NOT NULL,
      selected_at TEXT NOT NULL DEFAULT (datetime('now')),
      PRIMARY KEY (student_id, course_id),
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE
    );
  `);
}

db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    student_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id   INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
  );
`);

/* ---------- Students ---------- */

const findByEmailStmt = db.prepare("SELECT id FROM students WHERE email = ?");
const findByRollStmt = db.prepare("SELECT id FROM students WHERE roll_number = ?");
const findStudentByEmailStmt = db.prepare(`
  SELECT id, full_name, email, roll_number, branch, year, password_hash
  FROM students WHERE email = ?
`);
const findStudentByEmailAndRollStmt = db.prepare(`
  SELECT id, full_name, email, roll_number, branch, year
  FROM students WHERE email = ? AND roll_number = ?
`);
const insertStmt = db.prepare(`
  INSERT INTO students (full_name, email, roll_number, branch, year, password_hash)
  VALUES (?, ?, ?, ?, ?, ?)
`);
const updatePasswordStmt = db.prepare("UPDATE students SET password_hash = ? WHERE id = ?");

function emailExists(email) {
  return Boolean(findByEmailStmt.get(email));
}

function rollNumberExists(rollNumber) {
  return Boolean(findByRollStmt.get(rollNumber));
}

function createStudent(student) {
  const result = insertStmt.run(
    student.fullName,
    student.email,
    student.rollNumber,
    student.branch,
    student.year,
    student.passwordHash
  );
  return result.lastInsertRowid;
}

function findStudentByEmail(email) {
  return findStudentByEmailStmt.get(email) || null;
}

function findStudentByEmailAndRoll(email, rollNumber) {
  return findStudentByEmailAndRollStmt.get(email, rollNumber) || null;
}

function updatePassword(studentId, passwordHash) {
  updatePasswordStmt.run(passwordHash, studentId);
}

/* ---------- Courses ---------- */

const listCoursesStmt = db.prepare("SELECT id, name FROM courses ORDER BY sort_order, name");
const findCourseIdStmt = db.prepare("SELECT id FROM courses WHERE name = ? COLLATE NOCASE");

function listCourses() {
  return listCoursesStmt.all().map((row) => ({ id: row.id, name: row.name }));
}

function getStudentCourses(studentId) {
  return db
    .prepare(`
      SELECT c.name
      FROM student_courses sc
      JOIN courses c ON c.id = sc.course_id
      WHERE sc.student_id = ?
      ORDER BY c.sort_order, c.name
    `)
    .all(studentId)
    .map((row) => row.name);
}

const deleteCoursesStmt = db.prepare("DELETE FROM student_courses WHERE student_id = ?");
const insertCourseStmt = db.prepare(
  "INSERT OR IGNORE INTO student_courses (student_id, course_id) VALUES (?, ?)"
);

function setStudentCourses(studentId, courseNames) {
  const ids = [];
  for (const name of courseNames) {
    const row = findCourseIdStmt.get(name);
    if (!row) throw new Error("UNKNOWN_COURSE");
    if (!ids.includes(row.id)) ids.push(row.id);
  }

  db.exec("BEGIN");
  try {
    deleteCoursesStmt.run(studentId);
    for (const courseId of ids) insertCourseStmt.run(studentId, courseId);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

/* ---------- Admins ---------- */

const adminCountStmt = db.prepare("SELECT COUNT(*) AS n FROM admins");
const findAdminByEmailStmt = db.prepare(
  "SELECT id, full_name, email, password_hash FROM admins WHERE email = ?"
);
const insertAdminStmt = db.prepare(
  "INSERT INTO admins (full_name, email, password_hash) VALUES (?, ?, ?)"
);

function adminExists() {
  return adminCountStmt.get().n > 0;
}

function createAdmin(admin) {
  const result = insertAdminStmt.run(admin.fullName, admin.email, admin.passwordHash);
  return result.lastInsertRowid;
}

function findAdminByEmail(email) {
  return findAdminByEmailStmt.get(email) || null;
}

/* ---------- Admin sessions ---------- */

const insertAdminSessionStmt = db.prepare(
  "INSERT INTO admin_sessions (token_hash, admin_id, expires_at) VALUES (?, ?, ?)"
);
const findAdminSessionStmt = db.prepare(`
  SELECT a.id, a.full_name, a.email
  FROM admin_sessions s
  JOIN admins a ON a.id = s.admin_id
  WHERE s.token_hash = ? AND s.expires_at > ?
`);
const deleteAdminSessionStmt = db.prepare("DELETE FROM admin_sessions WHERE token_hash = ?");
const deleteExpiredAdminSessionsStmt = db.prepare(
  "DELETE FROM admin_sessions WHERE expires_at <= ?"
);

deleteExpiredAdminSessionsStmt.run(Date.now());

function createAdminSession(tokenHash, adminId, expiresAt) {
  insertAdminSessionStmt.run(tokenHash, adminId, expiresAt);
}

function findAdminSession(tokenHash) {
  return findAdminSessionStmt.get(tokenHash, Date.now()) || null;
}

function deleteAdminSession(tokenHash) {
  deleteAdminSessionStmt.run(tokenHash);
}

/* ---------- Admin student queries ---------- */

function escapeLike(text) {
  return text.replace(/[\\%_]/g, (character) => "\\" + character);
}

function listStudents(filters) {
  const search = cleanFilter(filters && filters.search);
  const branch = cleanFilter(filters && filters.branch);
  const course = cleanFilter(filters && filters.course);

  const where = [];
  const params = [];

  if (search) {
    const like = "%" + escapeLike(search) + "%";
    where.push("(st.full_name LIKE ? ESCAPE '\\' OR st.roll_number LIKE ? ESCAPE '\\')");
    params.push(like, like);
  }
  if (branch) {
    where.push("st.branch = ?");
    params.push(branch);
  }
  if (course) {
    where.push(
      "EXISTS (SELECT 1 FROM student_courses sc JOIN courses c ON c.id = sc.course_id " +
        "WHERE sc.student_id = st.id AND c.name = ? COLLATE NOCASE)"
    );
    params.push(course);
  }

  const sql =
    "SELECT st.id, st.full_name, st.email, st.roll_number, st.branch, st.year " +
    "FROM students st " +
    (where.length ? "WHERE " + where.join(" AND ") + " " : "") +
    "ORDER BY st.roll_number COLLATE NOCASE";

  return db
    .prepare(sql)
    .all(...params)
    .map((row) => ({
      id: row.id,
      fullName: row.full_name,
      email: row.email,
      rollNumber: row.roll_number,
      branch: row.branch,
      year: row.year,
      courses: getStudentCourses(row.id)
    }));
}

function getStudentDetail(studentId) {
  const row = db
    .prepare(
      "SELECT id, full_name, email, roll_number, branch, year, created_at FROM students WHERE id = ?"
    )
    .get(studentId);
  if (!row) return null;
  return {
    id: row.id,
    fullName: row.full_name,
    email: row.email,
    rollNumber: row.roll_number,
    branch: row.branch,
    year: row.year,
    registeredAt: row.created_at,
    courses: getStudentCourses(row.id)
  };
}

function cleanFilter(value) {
  return typeof value === "string" ? value.trim() : "";
}

/* ---------- Student sessions ---------- */

const insertSessionStmt = db.prepare(
  "INSERT INTO sessions (token_hash, student_id, expires_at) VALUES (?, ?, ?)"
);
const findSessionStudentStmt = db.prepare(`
  SELECT st.id, st.full_name, st.email, st.roll_number, st.branch, st.year
  FROM sessions s
  JOIN students st ON st.id = s.student_id
  WHERE s.token_hash = ? AND s.expires_at > ?
`);
const deleteSessionStmt = db.prepare("DELETE FROM sessions WHERE token_hash = ?");
const deleteStudentSessionsStmt = db.prepare("DELETE FROM sessions WHERE student_id = ?");
const deleteExpiredSessionsStmt = db.prepare("DELETE FROM sessions WHERE expires_at <= ?");

deleteExpiredSessionsStmt.run(Date.now());

function createSession(tokenHash, studentId, expiresAt) {
  insertSessionStmt.run(tokenHash, studentId, expiresAt);
}

function findSessionStudent(tokenHash) {
  return findSessionStudentStmt.get(tokenHash, Date.now()) || null;
}

function deleteSession(tokenHash) {
  deleteSessionStmt.run(tokenHash);
}

function deleteStudentSessions(studentId) {
  deleteStudentSessionsStmt.run(studentId);
}

module.exports = {
  db,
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
};
