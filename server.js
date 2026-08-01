import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import dotenv from 'dotenv';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { fileURLToPath } from 'url';
import path from 'path';

dotenv.config();

const app = express();
const DEFAULT_PORT = Number(process.env.PORT || 5001);
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/eyescare';

app.use(helmet());
app.use(cors());
app.use(morgan('dev'));
app.use(express.json());

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api/appointments', limiter);

const clinicSchema = new mongoose.Schema({
  name: String,
  type: { type: String, enum: ['hospital', 'clinic', 'optical_store'] },
  address: String,
  locality: String,
  city: String,
  location: { type: { type: String, default: 'Point' }, coordinates: [Number] },
  phone: String,
  hours: [{ day: String, open: String, close: String }],
  services: [String],
  rating: Number,
  reviewCount: Number,
  photoUrl: String,
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});
clinicSchema.index({ location: '2dsphere' });
const Clinic = mongoose.model('Clinic', clinicSchema);

const doctorSchema = new mongoose.Schema({
  clinicId: { type: mongoose.Schema.Types.ObjectId, ref: 'Clinic' },
  name: String,
  specialty: String,
  experienceYears: Number,
  bio: String,
  photoUrl: String
});
const Doctor = mongoose.model('Doctor', doctorSchema);

const availabilitySchema = new mongoose.Schema({
  doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor' },
  date: String,
  slots: [{ time: String, isBooked: Boolean }]
});
const Availability = mongoose.model('Availability', availabilitySchema);

const appointmentSchema = new mongoose.Schema({
  clinicId: { type: mongoose.Schema.Types.ObjectId, ref: 'Clinic' },
  doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor' },
  patientUserId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: false },
  patientName: String,
  patientPhone: String,
  date: String,
  time: String,
  status: { type: String, enum: ['requested', 'confirmed', 'cancelled', 'completed'], default: 'requested' },
  createdAt: { type: Date, default: Date.now }
});
const Appointment = mongoose.model('Appointment', appointmentSchema);

const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true, lowercase: true },
  passwordHash: String,
  role: { type: String, enum: ['patient', 'clinic_admin'], default: 'patient' }
});
const User = mongoose.model('User', userSchema);

const signToken = (user) => jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET || 'dev-secret', { expiresIn: '7d' });

app.post('/api/auth/register', async (req, res) => {
  const { name, email, password, role = 'patient' } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Please provide your name, email, and password.' });

  const existingUser = await User.findOne({ email });
  if (existingUser) return res.status(409).json({ error: 'An account with that email already exists.' });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = await User.create({ name, email, passwordHash, role });
  const token = signToken(user);
  res.status(201).json({ token, user: { id: user._id, name: user.name, email: user.email, role: user.role } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Please provide an email and password.' });

  const user = await User.findOne({ email });
  if (!user) return res.status(401).json({ error: 'Invalid email or password.' });

  const isValid = await bcrypt.compare(password, user.passwordHash);
  if (!isValid) return res.status(401).json({ error: 'Invalid email or password.' });

  const token = signToken(user);
  res.json({ token, user: { id: user._id, name: user.name, email: user.email, role: user.role } });
});

app.get('/api/clinics', async (req, res) => {
  const { lat, lng, radiusKm = 10, services, minRating = 0, openNow, search, sort = 'rating', type } = req.query;
  const requestedServices = services ? services.split(',').map((item) => item.trim()).filter(Boolean) : [];
  const searchText = search ? search.trim() : '';
  const filters = [{ type: { $in: ['hospital', 'clinic', 'optical_store'] } }];
  if (type) {
    filters.push({ type });
  }

  if (lat && lng) {
    filters.push({
      location: {
        $nearSphere: {
          $geometry: { type: 'Point', coordinates: [Number(lng), Number(lat)] },
          $maxDistance: Number(radiusKm) * 1000
        }
      }
    });
  }

  if (requestedServices.length) {
    filters.push({ services: { $all: requestedServices } });
  }

  if (minRating) {
    filters.push({ rating: { $gte: Number(minRating) } });
  }

  if (searchText) {
    const regex = new RegExp(searchText, 'i');
    filters.push({ $or: [{ name: regex }, { address: regex }, { locality: regex }, { city: regex }] });
  }

  if (openNow === 'true') {
    filters.push({ hours: { $exists: true, $ne: [] } });
  }

  const query = filters.length > 1 ? { $and: filters } : filters[0] || {};
  const sortOptions = sort === 'name' ? { name: 1 } : { rating: -1, reviewCount: -1 };

  const clinics = await Clinic.find(query).sort(sortOptions).limit(20);
  res.json(clinics);
});

app.get('/api/clinics/:id', async (req, res) => {
  const clinic = await Clinic.findById(req.params.id);
  if (!clinic) return res.status(404).json({ error: 'Clinic not found' });
  res.json(clinic);
});

app.get('/api/clinics/:id/doctors', async (req, res) => {
  const doctors = await Doctor.find({ clinicId: req.params.id });
  res.json(doctors);
});

app.get('/api/doctors/:id', async (req, res) => {
  const doctor = await Doctor.findById(req.params.id);
  if (!doctor) return res.status(404).json({ error: 'Doctor not found' });
  res.json(doctor);
});

app.get('/api/doctors/:id/availability', async (req, res) => {
  const date = req.query.date;
  if (!date) return res.status(400).json({ error: 'Please provide a date.' });

  const availability = await Availability.findOne({ doctorId: req.params.id, date });
  const defaultSlots = [
    { time: '09:30', isBooked: false },
    { time: '11:00', isBooked: false },
    { time: '14:30', isBooked: false }
  ];

  if (availability) {
    if (!availability.slots || availability.slots.length === 0) {
      availability.slots = defaultSlots;
      await availability.save();
    }
    return res.json(availability);
  }

  const doctor = await Doctor.findById(req.params.id);
  if (!doctor) {
    return res.status(404).json({ error: 'Doctor not found.' });
  }

  const newAvailability = await Availability.create({ doctorId: doctor._id, date, slots: defaultSlots });
  res.json(newAvailability);
});

app.post('/api/appointments', async (req, res) => {
  const { doctorId, date, time, patientName, patientPhone } = req.body;
  if (!doctorId || !date || !time || !patientName || !patientPhone) {
    return res.status(400).json({ error: 'Please provide the appointment details.' });
  }

  const doctor = await Doctor.findById(doctorId);
  if (!doctor) {
    return res.status(404).json({ error: 'Doctor not found.' });
  }

  const defaultSlots = [
    { time: '09:30', isBooked: false },
    { time: '11:00', isBooked: false },
    { time: '14:30', isBooked: false }
  ];

  let availability = await Availability.findOne({ doctorId, date });
  if (!availability) {
    availability = await Availability.create({ doctorId, date, slots: defaultSlots });
  }

  const slotExists = availability.slots.some((slot) => slot.time === time);
  if (!slotExists) {
    availability = await Availability.findOneAndUpdate(
      { doctorId, date },
      { $push: { slots: { time, isBooked: false } } },
      { new: true }
    );
  }

  const result = await Availability.findOneAndUpdate(
    { doctorId, date, 'slots.time': time, 'slots.isBooked': false },
    { $set: { 'slots.$.isBooked': true } },
    { new: true }
  );

  if (!result) {
    return res.status(409).json({ error: 'That slot is not available. Please choose another time.' });
  }

  const appointment = await Appointment.create({
    doctorId,
    clinicId: doctor.clinicId,
    patientName,
    patientPhone,
    date,
    time,
    status: 'requested'
  });

  res.status(201).json(appointment);
});

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

if (process.env.NODE_ENV === 'production') {
  app.use(express.static(path.join(__dirname, '../client/dist')));
  app.get('*', (req, res) => res.sendFile(path.join(__dirname, '../client/dist/index.html')));
}

const startServer = (port) => {
  const server = app.listen(port, () => console.log(`Server listening on ${port}`));
  server.on('error', (error) => {
    if (error.code === 'EADDRINUSE') {
      const nextPort = port + 1;
      console.warn(`Port ${port} is busy, trying ${nextPort} instead.`);
      server.close();
      startServer(nextPort);
    } else {
      throw error;
    }
  });
};

mongoose.connect(MONGO_URI).then(async () => {
  console.log('MongoDB connected');
  const clinicCount = await Clinic.countDocuments();
  const availabilityCount = await Availability.countDocuments();

  const seedAvailability = async (doctors) => {
    const today = new Date();
    const dates = Array.from({ length: 7 }, (_, index) => {
      const date = new Date(today);
      date.setDate(today.getDate() + index);
      return date.toISOString().split('T')[0];
    });

    const availabilityDocs = doctors.flatMap((doctor) =>
      dates.map((date) => ({
        doctorId: doctor._id,
        date,
        slots: [
          { time: '09:30', isBooked: false },
          { time: '11:00', isBooked: false },
          { time: '14:30', isBooked: false }
        ]
      }))
    );

    if (availabilityDocs.length) {
      await Availability.insertMany(availabilityDocs);
    }
  };

  if (clinicCount === 0) {
    const clinics = [
      {
        name: 'Lumen Eye Hospital',
        type: 'hospital',
        address: '12 MG Road, Bengaluru',
        locality: 'MG Road',
        city: 'Bengaluru',
        location: { type: 'Point', coordinates: [77.5946, 12.9716] },
        phone: '+91-804-567-1234',
        hours: [
          { day: 'Mon', open: '09:00', close: '20:00' },
          { day: 'Tue', open: '09:00', close: '20:00' },
          { day: 'Wed', open: '09:00', close: '20:00' },
          { day: 'Thu', open: '09:00', close: '20:00' },
          { day: 'Fri', open: '09:00', close: '20:00' },
          { day: 'Sat', open: '10:00', close: '18:00' }
        ],
        services: ['Cataract', 'LASIK', 'Glaucoma'],
        rating: 4.8,
        reviewCount: 180,
        photoUrl: ''
      },
      {
        name: 'Iris Vision Clinic',
        type: 'clinic',
        address: '45 Brigade Road, Bengaluru',
        locality: 'Brigade Road',
        city: 'Bengaluru',
        location: { type: 'Point', coordinates: [77.606, 12.97] },
        phone: '+91-804-123-4567',
        hours: [
          { day: 'Mon', open: '09:00', close: '19:00' },
          { day: 'Tue', open: '09:00', close: '19:00' },
          { day: 'Wed', open: '09:00', close: '19:00' },
          { day: 'Thu', open: '09:00', close: '19:00' },
          { day: 'Fri', open: '09:00', close: '19:00' },
          { day: 'Sat', open: '10:00', close: '17:00' }
        ],
        services: ['Dry Eye', 'Kids Eyecare', 'Glaucoma'],
        rating: 4.5,
        reviewCount: 95,
        photoUrl: ''
      },
      {
        name: 'Vista Optical House',
        type: 'optical_store',
        address: '88 Indiranagar, Bengaluru',
        locality: 'Indiranagar',
        city: 'Bengaluru',
        location: { type: 'Point', coordinates: [77.6412, 12.9784] },
        phone: '+91-804-765-4321',
        hours: [
          { day: 'Mon', open: '10:00', close: '20:00' },
          { day: 'Tue', open: '10:00', close: '20:00' },
          { day: 'Wed', open: '10:00', close: '20:00' },
          { day: 'Thu', open: '10:00', close: '20:00' },
          { day: 'Fri', open: '10:00', close: '20:00' },
          { day: 'Sat', open: '10:00', close: '18:00' }
        ],
        services: ['Eye Exams', 'Contact Lenses', 'Optical Care'],
        rating: 4.6,
        reviewCount: 130,
        photoUrl: ''
      }
    ];
    const createdClinics = await Clinic.insertMany(clinics);
    const doctors = [
      { clinicId: createdClinics[0]._id, name: 'Dr. Neha Rao', specialty: 'Cataract Surgeon', experienceYears: 14, bio: 'Specializes in premium lens replacement and surgical outcomes.' },
      { clinicId: createdClinics[1]._id, name: 'Dr. Anil Menon', specialty: 'Pediatric Ophthalmology', experienceYears: 9, bio: 'Leading expert in child eye screening and vision care.' },
      { clinicId: createdClinics[2]._id, name: 'Dr. Priya Shah', specialty: 'Refractive Vision', experienceYears: 11, bio: 'Focuses on vision correction and optical guidance.' }
    ];
    const createdDoctors = await Doctor.insertMany(doctors);
    await seedAvailability(createdDoctors);
  }

  if (availabilityCount === 0 && clinicCount > 0) {
    const existingDoctors = await Doctor.find();
    await seedAvailability(existingDoctors);
  }
}).then(() => {
  startServer(DEFAULT_PORT);
}).catch((error) => {
  console.error(error);
});
