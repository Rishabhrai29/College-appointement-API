// Imported all the dependencies which is required in this project.

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');

const app = express();
app.use(express.json());

// MongoDB connection
mongoose.connect('mongodb://localhost:27017/college_appointment', {
    useNewUrlParser: true,   
    useUnifiedTopology: true,
});

const JWT_SECRET = "key";

// Creating User Schema
const userSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    name: { type: String, required: true },
    role: { type: String, enum: ['professor', 'student'], required: true },
}, { timestamps: true });

const User = mongoose.model('User', userSchema);

// Creating Availability Schema
const availabilitySchema = new mongoose.Schema({
    professorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    startTime: { type: Date, required: true },
    endTime: { type: Date, required: true },
    isBooked: { type: Boolean, default: false },
}, { timestamps: true });

const Availability = mongoose.model('Availability', availabilitySchema);

// Creating Appointment Schema
const appointmentSchema = new mongoose.Schema({
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    professorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    availabilityId: { type: mongoose.Schema.Types.ObjectId, ref: 'Availability', required: true },
    startTime: { type: Date, required: true },
    endTime: { type: Date, required: true },
    status: { type: String, enum: ['scheduled', 'cancelled'], default: 'scheduled' },
}, { timestamps: true });

const Appointment = mongoose.model('Appointment', appointmentSchema);

// Authentication middleware for valid users (authorized also)
const authenticateToken = async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: "Access token required" });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);
        if (!user) {
            return res.status(403).json({ error: "Invalid token" });
        }
        req.user = user;
        next();
    } catch (error) {
        return res.status(403).json({ error: "Invalid token" });
    }
};

// Checking for professor
const requireProfessor = (req, res, next) => {
    if (req.user.role !== 'professor') {
        return res.status(403).json({ error: "Professor access required" });
    }
    next();
};

// checking for student
const requireStudent = (req, res, next) => {
    if (req.user.role !== 'student') {
        return res.status(403).json({ error: "Student access required" });
    }
    next();
};


//Routes 
// Register 
app.post('/api/auth/register', [
    body('email').isEmail().withMessage('Please provide a valid email'),
    body('password').isLength({ min: 6 }).withMessage('Password must be at least 6 characters'),
    body('name').notEmpty().withMessage('Name is required'),
    body('role').isIn(['student', 'professor']).withMessage('Role must be either student or professor'),
], async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { email, password, name, role } = req.body;
        
        // Check if user exists
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ error: "User already exists" });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 12);

        // Create user
        const user = new User({
            email,
            password: hashedPassword,
            name,
            role
        });

        await user.save();

        res.status(201).json({
            message: "User registered successfully",
            user: { id: user._id, email: user.email, name: user.name, role: user.role }
        });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ error: "Server error" });
    }
});

// Login 
app.post('/api/auth/login', [
    body('email').isEmail().withMessage('Please provide a valid email'),
    body('password').notEmpty().withMessage('Password is required'),
], async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({ error: "Invalid credentials" });
        }

        // Verify password
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }

        // Generate JWT
        const token = jwt.sign(
            { userId: user._id, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            message: 'Login successful',
            token,
            user: { id: user._id, email: user.email, name: user.name, role: user.role }
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Professor sets availability
app.post('/api/professor/availability', authenticateToken, requireProfessor, [
    body('startTime').isISO8601().withMessage('Invalid start time format'),
    body('endTime').isISO8601().withMessage('Invalid end time format')
], async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { startTime, endTime } = req.body;
        const startDate = new Date(startTime);
        const endDate = new Date(endTime);

        if (startDate >= endDate) {
            return res.status(400).json({ error: 'Start time must be before end time' });
        }

        if (startDate < new Date()) {
            return res.status(400).json({ error: 'Cannot set availability in the past' });
        }

        // Check for overlapping availability
        const overlapping = await Availability.findOne({
            professorId: req.user._id,
            $or: [
                { startTime: { $lt: endDate }, endTime: { $gt: startDate } }
            ]
        });

        if (overlapping) {
            return res.status(400).json({ error: 'Time slot overlaps with existing availability' });
        }

        const availability = new Availability({
            professorId: req.user._id,
            startTime: startDate,
            endTime: endDate
        });

        await availability.save();

        res.status(201).json({
            message: 'Availability set successfully',
            availability: {
                id: availability._id,
                startTime: availability.startTime,
                endTime: availability.endTime,
                isBooked: availability.isBooked
            }
        });
    } catch (error) {
        console.error('Set availability error:', error);
        res.status(500).json({ error: "Server error" });
    }
});

// Get professor's availability
app.get('/api/professor/:professorId/availability', authenticateToken, async (req, res) => {
    try {
        const { professorId } = req.params;

        // Verify professor exists
        const professor = await User.findById(professorId);
        if (!professor || professor.role !== 'professor') {
            return res.status(404).json({ error: 'Professor not found' });
        }

        const availabilities = await Availability.find({
            professorId,
            isBooked: false,
            startTime: { $gt: new Date() }
        }).sort({ startTime: 1 });

        res.json({
            professor: { id: professor._id, name: professor.name },
            availableSlots: availabilities.map(slot => ({
                id: slot._id,
                startTime: slot.startTime,
                endTime: slot.endTime
            }))
        });
    } catch (error) {
        console.error('Get availability error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Student books appointment
app.post('/api/student/book-appointment', authenticateToken, requireStudent, [
    body('professorId').isMongoId().withMessage('Invalid professor ID'),
    body('availabilityId').isMongoId().withMessage('Invalid availability ID')
], async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { professorId, availabilityId } = req.body;

        // Verify professor exists
        const professor = await User.findById(professorId);
        if (!professor || professor.role !== 'professor') {
            return res.status(404).json({ error: 'Professor not found' });
        }

        // Verify availability slot exists and is not booked
        const availability = await Availability.findOne({
            _id: availabilityId,
            professorId,
            isBooked: false
        });

        if (!availability) {
            return res.status(400).json({ error: 'Time slot not available' });
        }

        if (availability.startTime <= new Date()) {
            return res.status(400).json({ error: 'Cannot book past time slots' });
        }

        // Create appointment
        const appointment = new Appointment({
            studentId: req.user._id,
            professorId,
            availabilityId,
            startTime: availability.startTime,
            endTime: availability.endTime
        });

        await appointment.save();

        // Mark availability as booked
        availability.isBooked = true;
        await availability.save();

        await appointment.populate(['studentId', 'professorId']);

        res.status(201).json({
            message: 'Appointment booked successfully',
            appointment: {
                id: appointment._id,
                student: { id: appointment.studentId._id, name: appointment.studentId.name },
                professor: { id: appointment.professorId._id, name: appointment.professorId.name },
                startTime: appointment.startTime,
                endTime: appointment.endTime,
                status: appointment.status
            }
        });
    } catch (error) {
        console.error('Book appointment error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Professor cancels appointment
app.delete('/api/professor/appointment/:appointmentId', authenticateToken, requireProfessor, async (req, res) => {
    try {
        const { appointmentId } = req.params;

        const appointment = await Appointment.findOne({
            _id: appointmentId,
            professorId: req.user._id,
            status: 'scheduled'
        });

        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        // Update appointment status
        appointment.status = 'cancelled';
        await appointment.save();

        // Free up the availability slot
        await Availability.findByIdAndUpdate(
            appointment.availabilityId,
            { isBooked: false }
        );

        res.json({ message: 'Appointment cancelled successfully' });
    } catch (error) {
        console.error('Cancel appointment error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get student's appointments
app.get('/api/student/appointments', authenticateToken, requireStudent, async (req, res) => {
    try {
        const appointments = await Appointment.find({
            studentId: req.user._id,
            status: 'scheduled'
        }).populate('professorId', 'name email').sort({ startTime: 1 });

        res.json({
            appointments: appointments.map(apt => ({
                id: apt._id,
                professor: { id: apt.professorId._id, name: apt.professorId.name },
                startTime: apt.startTime,
                endTime: apt.endTime,
                status: apt.status
            }))
        });
    } catch (error) {
        console.error('Get student appointments error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get professor's appointments
app.get('/api/professor/appointments', authenticateToken, requireProfessor, async (req, res) => {
    try {
        const appointments = await Appointment.find({
            professorId: req.user._id
        }).populate('studentId', 'name email').sort({ startTime: 1 });

        res.json({
            appointments: appointments.map(apt => ({
                id: apt._id,
                student: { id: apt.studentId._id, name: apt.studentId.name },
                startTime: apt.startTime,
                endTime: apt.endTime,
                status: apt.status
            }))
        });
    } catch (error) {
        console.error('Get professor appointments error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get all professors (for students to see available professors)
app.get('/api/professors', authenticateToken, async (req, res) => {
    try {
        const professors = await User.find({ role: 'professor' }).select('name email');
        res.json({
            professors: professors.map(prof => ({
                id: prof._id,
                name: prof.name,
                email: prof.email
            }))
        });
    } catch (error) {
        console.error('Get professors error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Student cancels appointment
app.delete('/api/student/appointment/:appointmentId', authenticateToken, requireStudent, async (req, res) => {
    try {
        const { appointmentId } = req.params;

        const appointment = await Appointment.findOne({
            _id: appointmentId,
            studentId: req.user._id,
            status: 'scheduled'
        });

        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        // Update appointment status
        appointment.status = 'cancelled';
        await appointment.save();

        // Free up the availability slot
        await Availability.findByIdAndUpdate(
            appointment.availabilityId,
            { isBooked: false }
        );

        res.json({ message: 'Appointment cancelled successfully' });
    } catch (error) {
        console.error('Cancel appointment error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Error handling middleware
app.use((error, req, res, next) => {
    console.error('Unhandled error:', error);
    res.status(500).json({ error: 'Internal server error' });
});

// 404 handler
app.use((req, res) => {
    res.status(404).json({ error: 'Route not found' });
});

const PORT = process.env.PORT || 3000;

if (process.env.NODE_ENV !== 'test') {
    app.listen(PORT, () => {
        console.log(`Server running on port ${PORT}`);
    });
}

module.exports = app;