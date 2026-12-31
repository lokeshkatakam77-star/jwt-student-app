
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
require("dotenv").config();

const app = express();

// Middleware
app.use(cors({
    origin: [
        "http://localhost:5173",
        "https://jwt-student-app.vercel.app"
    ]
}));

app.use(express.json());

// Demo user store
let users = [];

// Initial student records
let students = [
    { id: 1, name: "Ravi", course: "Java Full Stack" },
    { id: 2, name: "Kiran", course: "ReactJS" },
    { id: 3, name: "Suresh", course: "Angular" }
];

// Initialize admin user
async function initializeUser() {
    const hashedPassword = await bcrypt.hash("admin123", 10);

    users.push({
        id: 1,
        username: "admin",
        password: hashedPassword
    });
}

// POST /api/login
app.post("/api/login", async (req, res) => {
    const { username, password } = req.body;

    const user = users.find(u => u.username === username);

    if (!user) {
        return res.status(401).json({
            message: "Invalid username or password"
        });
    }

    const validPassword = await bcrypt.compare(
        password,
        user.password
    );

    if (!validPassword) {
        return res.status(401).json({
            message: "Invalid username or password"
        });
    }

    const token = jwt.sign(
        {
            id: user.id,
            username: user.username
        },
        process.env.JWT_SECRET,
        {
            expiresIn: process.env.JWT_EXPIRES_IN || "1h"
        }
    );

    res.json({
        message: "Login successful",
        token: token,
        username: user.username
    });
});

// JWT authentication middleware
function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
            message: "Access denied. Token missing."
        });
    }

    const token = authHeader.split(" ")[1];

    try {
        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        req.user = decoded;
        next();

    } catch (error) {
        return res.status(403).json({
            message: "Invalid or expired token"
        });
    }
}

// GET /api/students
app.get("/api/students", verifyToken, (req, res) => {
    res.json({
        message: "Students retrieved successfully",
        user: req.user.username,
        students: students
    });
});

// POST /api/students
// Add student with duplicate validation
app.post("/api/students", verifyToken, (req, res) => {
    const { name, course } = req.body;

    // Validate input
    if (
        typeof name !== "string" ||
        typeof course !== "string" ||
        !name.trim() ||
        !course.trim()
    ) {
        return res.status(400).json({
            message: "Name and course are required"
        });
    }

    // Normalize values for case-insensitive comparison
    const normalizedName = name.trim().toLowerCase();
    const normalizedCourse = course.trim().toLowerCase();

    // Check duplicate name AND course
    const existingStudent = students.find(student =>
        student.name.trim().toLowerCase() === normalizedName &&
        student.course.trim().toLowerCase() === normalizedCourse
    );

    // Reject duplicate
    if (existingStudent) {
        return res.status(409).json({
            message: "Duplicate not allowed!"
        });
    }

    // Create new student
    const newStudent = {
        id: Date.now(),
        name: name.trim(),
        course: course.trim()
    };

    students.push(newStudent);

    return res.status(201).json({
        message: "Student added successfully",
        student: newStudent
    });
});

// DELETE /api/students/:id
app.delete("/api/students/:id", verifyToken, (req, res) => {
    const id = Number(req.params.id);

    const initialLength = students.length;

    students = students.filter(student => student.id !== id);

    if (students.length === initialLength) {
        return res.status(404).json({
            message: "Student not found"
        });
    }

    res.json({
        message: "Student deleted successfully"
    });
});

// Start server
const PORT = process.env.PORT || 5000;

initializeUser()
    .then(() => {
        app.listen(PORT, () => {
            console.log(`Server running on port ${PORT}`);
        });
    })
    .catch(error => {
        console.error("Failed to initialize server:", error);
    });
