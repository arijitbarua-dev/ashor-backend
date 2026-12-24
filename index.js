import express from 'express';
import cors from 'cors';
import crypto from 'crypto';
import 'dotenv/config';
import { MongoClient, ObjectId } from 'mongodb';

const app = express();
const port = process.env.PORT || process.env.port || 5000;

// middleware
app.use(express.json({ limit: '10mb' }));
app.use(cors());

const myLogger = (req, res, next) => {
  console.log("Now hitting api", req.url, req.headers)
  next();
}

// MongoDB
const client = new MongoClient(process.env.MONGODB_URL);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const connectedClient = await connectToMongoDB();
const database = connectedClient.db("ashor");
const userCollection = database.collection("user");
const sessionCollection = database.collection("session");
const eventsCollection = database.collection("events");
const bookingsCollection = database.collection("bookings");
const paymentsCollection = database.collection("payments");
const inFlightStripeConfirms = new Map();

const JWT_SECRET =
  process.env.JWT_SECRET ||
  process.env.BETTER_AUTH_SECRET ||
  "ashor-jwt-secret-key";

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + "=".repeat(padLen), "base64").toString("utf8");
}

function signJwt(payload, expiresInSeconds = 60 * 60 * 24 * 7) {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const now = Math.floor(Date.now() / 1000);
  const body = base64UrlEncode(
    JSON.stringify({ ...payload, iat: now, exp: now + expiresInSeconds })
  );
  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${header}.${body}`)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
  return `${header}.${body}.${signature}`;
}

function verifyJwt(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${header}.${body}`)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) {
    return null;
  }

  const payload = JSON.parse(base64UrlDecode(body));
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
    return null;
  }
  return payload;
}

async function findUserByIdentity(userId, email) {
  if (userId) {
    const byId = ObjectId.isValid(userId)
      ? await userCollection.findOne({ _id: new ObjectId(userId) })
      : await userCollection.findOne({ id: String(userId) });
    if (byId) return byId;
  }
  if (email) {
    return await userCollection.findOne({ email: String(email) });
  }
  return null;
}

app.get('/', (req, res) => {
  res.send('Hello World!');
});

// Issue a signed JWT from a valid Better Auth session token (or email)
app.post('/jwt', myLogger, async (req, res) => {
  try {
    const { sessionToken, email } = req.body || {};
    let user = null;

    if (sessionToken) {
      const session = await sessionCollection.findOne({ token: String(sessionToken) });
      if (!session) {
        return res.status(401).json({ status: 401, message: 'Invalid session' });
      }
      if (session.expiresAt && new Date(session.expiresAt).getTime() < Date.now()) {
        return res.status(401).json({ status: 401, message: 'Session expired' });
      }
      user = await findUserByIdentity(session.userId, email);
    } else if (email) {
      user = await findUserByIdentity(null, email);
    }

    if (!user) {
      return res.status(401).json({ status: 401, message: 'Unauthorized' });
    }
    if (user.status === 'Blocked') {
      return res.status(403).json({ status: 403, message: 'Account is blocked' });
    }

    const role = (user.role || 'attendee').toLowerCase();
    const token = signJwt({
      sub: user._id.toString(),
      email: user.email,
      name: user.name,
      role,
    });

    res.status(200).json({ token, role });
  } catch (err) {
    console.error(err);
    res.status(500).json({ status: 500, message: 'Failed to issue token' });
  }
});

// Auth middleware: verifies Bearer JWT (with Better Auth session token fallback)
const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    const token = authHeader && authHeader.startsWith('Bearer ')
      ? authHeader.split(' ')[1]
      : null;

    if (!token) {
      return res.status(401).send({ status: 401, message: "Unauthorized" });
    }

    let user = null;
    const jwtPayload = verifyJwt(token);

    if (jwtPayload) {
      user = await findUserByIdentity(jwtPayload.sub, jwtPayload.email);
    } else {
      const session = await sessionCollection.findOne({ token });
      if (!session) {
        return res.status(401).send({ status: 401, message: "Unauthorized" });
      }
      if (session.expiresAt && new Date(session.expiresAt).getTime() < Date.now()) {
        return res.status(401).send({ status: 401, message: "Session expired" });
      }
      user = await findUserByIdentity(session.userId, null);
    }

    if (!user) {
      return res.status(401).send({ status: 401, message: "Unauthorized" });
    }
    if (user.status === 'Blocked') {
      return res.status(403).send({ status: 403, message: "Account is blocked" });
    }

    req.user = {
      ...user,
      _id: user._id.toString(),
      role: (user.role || 'attendee').toLowerCase(),
    };
    next();
  } catch (err) {
    console.error(err);
    res.status(500).send({ status: 500, message: "Authentication failed" });
  }
};

// Role-checking middlewares
const verifyRole = (...allowedRoles) => (req, res, next) => {
  const userRole = (req.user?.role || '').toLowerCase();
  if (!allowedRoles.includes(userRole)) {
    return res.status(403).send({
      status: 403,
      message: `Forbidden: requires ${allowedRoles.join(' or ')} role`,
    });
  }
  next();
};

const verifyAdmin = verifyRole('admin');
const verifyOrganizer = verifyRole('organizer');
const verifyAttendee = verifyRole('attendee');

// ========================
// USERS ENDPOINTS
// ========================
app.get('/users', myLogger, verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { search, role, status } = req.query;
    const query = {};

    if (search) {
      query.$or = [
        { name: { $regex: search, $options: 'i' } },
        { email: { $regex: search, $options: 'i' } },
      ];
    }
    if (role && role !== 'All roles') {
      query.role = String(role).toLowerCase();
    }
    if (status === 'Blocked') {
      query.status = 'Blocked';
    } else if (status === 'Active') {
      query.$or = [...(query.$or || []), { status: { $ne: 'Blocked' } }];
      if (search) {
        delete query.$or;
        query.$and = [
          {
            $or: [
              { name: { $regex: search, $options: 'i' } },
              { email: { $regex: search, $options: 'i' } },
            ],
          },
          { status: { $ne: 'Blocked' } },
        ];
      }
    }

    const users = await userCollection.find(query).sort({ createdAt: -1 }).toArray();

    // Enrich with activity counts
    const [allUsers, bookingsByUser, eventsByOrganizer] = await Promise.all([
      userCollection.find().toArray(),
      bookingsCollection.aggregate([
        { $group: { _id: '$attendeeEmail', count: { $sum: 1 } } },
      ]).toArray(),
      eventsCollection.aggregate([
        { $group: { _id: '$organizerEmail', count: { $sum: 1 } } },
      ]).toArray(),
    ]);

    const bookingMap = new Map(bookingsByUser.map((b) => [b._id, b.count]));
    const eventMap = new Map(eventsByOrganizer.map((e) => [e._id, e.count]));

    const enriched = users.map((u) => {
      const userRole = (u.role || 'attendee').toLowerCase();
      const activityCount =
        userRole === 'organizer'
          ? eventMap.get(u.email) || 0
          : bookingMap.get(u.email) || 0;
      const activity =
        userRole === 'admin'
          ? 'Admin'
          : userRole === 'organizer'
            ? `${activityCount} ${activityCount === 1 ? 'event' : 'events'}`
            : `${activityCount} ${activityCount === 1 ? 'booking' : 'bookings'}`;

      return {
        ...u,
        _id: u._id.toString(),
        role: userRole,
        status: u.status === 'Blocked' ? 'Blocked' : 'Active',
        activity,
      };
    });

    const stats = {
      attendees: allUsers.filter((u) => (u.role || 'attendee').toLowerCase() === 'attendee').length,
      organizers: allUsers.filter((u) => (u.role || '').toLowerCase() === 'organizer').length,
      admins: allUsers.filter((u) => (u.role || '').toLowerCase() === 'admin').length,
      blocked: allUsers.filter((u) => u.status === 'Blocked').length,
      total: allUsers.length,
    };

    res.status(200).json({ users: enriched, stats });
  } catch (error) {
    res.status(500).json({
      message: "Failed to fetch users",
      error: error.message,
    });
  }
});

app.patch('/users/:id', myLogger, verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid user ID' });
    }

    const updates = {};
    if (req.body.role) {
      updates.role = String(req.body.role).toLowerCase();
    }
    if (req.body.status) {
      updates.status = req.body.status;
    }
    updates.updatedAt = new Date();

    const result = await userCollection.findOneAndUpdate(
      { _id: new ObjectId(id) },
      { $set: updates },
      { returnDocument: 'after' }
    );

    if (!result) {
      return res.status(404).json({ message: 'User not found' });
    }

    res.status(200).json({ ...result, _id: result._id.toString() });
  } catch (error) {
    res.status(500).json({ message: 'Failed to update user', error: error.message });
  }
});

// ========================
// EVENTS ENDPOINTS
// ========================
function isUpcomingEventDate(dateStr) {
  if (!dateStr) return true;
  const parsed = new Date(dateStr);
  if (Number.isNaN(parsed.getTime())) return true;
  const todayStart = new Date();
  todayStart.setHours(0, 0, 0, 0);
  return parsed.getTime() >= todayStart.getTime();
}

function normalizeEvent(doc) {
  if (!doc) return null;
  const tiers = Array.isArray(doc.tiers) ? doc.tiers : [];
  const totalSeats = tiers.reduce((sum, t) => sum + (Number(t.seats) || 0), 0);
  const soldSeats = tiers.reduce((sum, t) => sum + (Number(t.sold) || 0), 0);
  const minPrice = tiers.length
    ? Math.min(...tiers.map((t) => Number(t.price) || 0))
    : 0;

  let status = doc.status || 'In review';
  if (status === 'Live' && totalSeats > 0 && soldSeats >= totalSeats) {
    status = 'Sold out';
  }

  return {
    ...doc,
    _id: doc._id.toString(),
    totalSeats,
    soldSeats,
    remainingSeats: Math.max(0, totalSeats - soldSeats),
    minPrice,
    status,
  };
}

app.get('/events', myLogger, async (req, res, next) => {
  if (req.query.publicOnly === 'true') return next();
  return verifyToken(req, res, () => {
    if (req.user.role === 'attendee') {
      return res.status(403).json({ status: 403, message: 'Forbidden' });
    }
    next();
  });
}, async (req, res) => {
  try {
    const {
      status,
      category,
      city,
      search,
      organizerEmail,
      sort,
      hideSoldOut,
      publicOnly,
      upcomingOnly,
      limit,
    } = req.query;

    const query = {};

    if (publicOnly === 'true') {
      query.status = 'Live';
    } else if (status && status !== 'All statuses') {
      query.status = status;
    }

    if (category && category !== 'All categories') {
      query.category = { $regex: `^${String(category).replace(/s$/i, '')}`, $options: 'i' };
    }
    if (city && city !== 'All cities') {
      query.city = city;
    }
    if (organizerEmail) {
      query.organizerEmail = organizerEmail;
    }
    if (search) {
      query.$or = [
        { name: { $regex: search, $options: 'i' } },
        { venue: { $regex: search, $options: 'i' } },
        { category: { $regex: search, $options: 'i' } },
        { city: { $regex: search, $options: 'i' } },
        { organizerName: { $regex: search, $options: 'i' } },
      ];
    }

    const docs = await eventsCollection.find(query).sort({ createdAt: -1 }).toArray();
    let normalized = docs.map(normalizeEvent);

    if (upcomingOnly === 'true') {
      normalized = normalized.filter((ev) => isUpcomingEventDate(ev.date));
    }

    if (hideSoldOut === 'true') {
      normalized = normalized.filter((ev) => ev.remainingSeats > 0 && ev.status !== 'Sold out');
    }

    if (sort === 'Price: low to high') {
      normalized.sort((a, b) => a.minPrice - b.minPrice);
    } else if (sort === 'Price: high to low') {
      normalized.sort((a, b) => b.minPrice - a.minPrice);
    } else if (sort === 'Soonest first') {
      normalized.sort((a, b) => new Date(a.date).getTime() - new Date(b.date).getTime());
    }

    const parsedLimit = Number(limit);
    if (parsedLimit > 0) {
      normalized = normalized.slice(0, parsedLimit);
    }

    res.status(200).json(normalized);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch events', error: error.message });
  }
});

app.get('/events/:id', myLogger, async (req, res, next) => {
  if (req.query.publicOnly === 'true') return next();
  return verifyToken(req, res, () => {
    if (req.user.role === 'attendee') {
      return res.status(403).json({ status: 403, message: 'Forbidden' });
    }
    next();
  });
}, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid event ID' });
    }

    const doc = await eventsCollection.findOne({ _id: new ObjectId(id) });
    if (!doc) {
      return res.status(404).json({ message: 'Event not found' });
    }

    const normalized = normalizeEvent(doc);
    if (req.query.publicOnly === 'true' && normalized.status !== 'Live' && normalized.status !== 'Sold out') {
      return res.status(404).json({ message: 'Event is not live' });
    }

    res.status(200).json(normalized);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch event', error: error.message });
  }
});

app.post('/events', myLogger, verifyToken, verifyOrganizer, async (req, res) => {
  try {
    const {
      name,
      category,
      date,
      starts,
      venue,
      city,
      description,
      posterUrl,
      tiers,
      organizerName,
      organizerEmail,
    } = req.body;

    if (!name || !category || !date || !starts || !venue || !city) {
      return res.status(400).json({ message: 'Missing required event fields' });
    }

    const sanitizedTiers = (Array.isArray(tiers) ? tiers : []).map((t, index) => ({
      id: t.id || `tier-${Date.now()}-${index}`,
      name: String(t.name || 'General'),
      price: Number(t.price) || 0,
      seats: Number(t.seats) || 0,
      sold: 0,
      description: t.description || '',
    }));

    const newEvent = {
      name: String(name).trim(),
      category: String(category),
      date: String(date),
      starts: String(starts),
      venue: String(venue).trim(),
      city: String(city),
      description: String(description || ''),
      posterUrl: posterUrl || '',
      tiers: sanitizedTiers,
      organizerName: organizerName || 'Organizer',
      organizerEmail: organizerEmail || '',
      status: 'In review',
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await eventsCollection.insertOne(newEvent);
    const created = await eventsCollection.findOne({ _id: result.insertedId });
    res.status(201).json(normalizeEvent(created));
  } catch (error) {
    res.status(500).json({ message: 'Failed to create event', error: error.message });
  }
});

app.patch('/events/:id', myLogger, verifyToken, verifyRole('organizer', 'admin'), async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid event ID' });
    }

    const existing = await eventsCollection.findOne({ _id: new ObjectId(id) });
    if (!existing) {
      return res.status(404).json({ message: 'Event not found' });
    }

    const updates = { updatedAt: new Date() };
    const allowedFields = [
      'name',
      'category',
      'date',
      'starts',
      'venue',
      'city',
      'description',
      'posterUrl',
      'status',
    ];

    for (const field of allowedFields) {
      if (req.body[field] !== undefined) {
        updates[field] = req.body[field];
      }
    }

    if (Array.isArray(req.body.tiers)) {
      const existingTierMap = new Map(
        (existing.tiers || []).map((t) => [t.id, Number(t.sold) || 0])
      );
      for (const tier of req.body.tiers) {
        const sold = existingTierMap.get(tier.id) ?? (Number(tier.sold) || 0);
        if (Number(tier.seats) < sold) {
          return res.status(400).json({
            message: `${sold} seats are already sold for "${tier.name}", so seats cannot go below ${sold}.`,
          });
        }
      }
      updates.tiers = req.body.tiers.map((t, index) => ({
        id: t.id || `tier-${Date.now()}-${index}`,
        name: String(t.name || 'General'),
        price: Number(t.price) || 0,
        seats: Number(t.seats) || 0,
        sold: existingTierMap.get(t.id) ?? (Number(t.sold) || 0),
        description: t.description || '',
      }));
    }

    if (req.body.status === 'Live' && !existing.publishedAt) {
      updates.publishedAt = new Date();
    }

    const updated = await eventsCollection.findOneAndUpdate(
      { _id: new ObjectId(id) },
      { $set: updates },
      { returnDocument: 'after' }
    );

    res.status(200).json(normalizeEvent(updated));
  } catch (error) {
    res.status(500).json({ message: 'Failed to update event', error: error.message });
  }
});

app.delete('/events/:id', myLogger, verifyToken, verifyOrganizer, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid event ID' });
    }

    const existing = await eventsCollection.findOne({ _id: new ObjectId(id) });
    if (!existing) {
      return res.status(404).json({ message: 'Event not found' });
    }

    const normalized = normalizeEvent(existing);
    if (normalized.status === 'Live' || normalized.soldSeats > 0) {
      return res.status(400).json({
        message: 'Live events or events with sold tickets cannot be deleted.',
      });
    }

    await eventsCollection.deleteOne({ _id: new ObjectId(id) });
    res.status(200).json({ deleted: true, id });
  } catch (error) {
    res.status(500).json({ message: 'Failed to delete event', error: error.message });
  }
});

// ========================
// BOOKINGS & PAYMENTS ENDPOINTS
// ========================
app.get('/bookings', myLogger, verifyToken, async (req, res) => {
  try {
    const { search, event, status, organizerEmail, attendeeEmail } = req.query;
    const query = {};

    if (organizerEmail) query.organizerEmail = organizerEmail;
    if (attendeeEmail) query.attendeeEmail = attendeeEmail;
    if (event && event !== 'All events') query.eventName = event;
    if (status && status !== 'All statuses') query.status = status;
    if (search) {
      query.$or = [
        { attendeeName: { $regex: search, $options: 'i' } },
        { code: { $regex: search, $options: 'i' } },
      ];
    }

    const bookings = await bookingsCollection.find(query).sort({ createdAt: -1 }).toArray();
    const eventIds = Array.from(
      new Set(
        bookings
          .map((b) => b.eventId)
          .filter((id) => id && ObjectId.isValid(id))
      )
    ).map((id) => new ObjectId(id));

    const eventDocs = eventIds.length
      ? await eventsCollection.find({ _id: { $in: eventIds } }).toArray()
      : [];
    const eventMap = new Map(eventDocs.map((e) => [e._id.toString(), e]));

    res.status(200).json(
      bookings.map((b) => {
        const ev = eventMap.get(b.eventId);
        return {
          ...b,
          _id: b._id.toString(),
          eventDate: ev?.date || '',
          eventStarts: ev?.starts || '',
          eventVenue: ev?.venue || '',
          eventCity: ev?.city || '',
          posterUrl: ev?.posterUrl || '',
          organizerName: ev?.organizerName || '',
        };
      })
    );
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch bookings', error: error.message });
  }
});

app.get('/bookings/check-existing', myLogger, verifyToken, async (req, res) => {
  try {
    const { eventId, attendeeEmail } = req.query;
    if (!eventId || !attendeeEmail) {
      return res.status(200).json({ booked: false });
    }
    const existing = await bookingsCollection.findOne({
      eventId: String(eventId),
      attendeeEmail: String(attendeeEmail),
      status: { $in: ['Paid', 'Approved', 'Completed'] },
    });
    res.status(200).json({
      booked: Boolean(existing),
      booking: existing ? { ...existing, _id: existing._id.toString() } : null,
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to check existing booking', error: error.message });
  }
});

app.get('/bookings/:id', myLogger, verifyToken, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid booking ID' });
    }
    const booking = await bookingsCollection.findOne({ _id: new ObjectId(id) });
    if (!booking) {
      return res.status(404).json({ message: 'Booking not found' });
    }
    const ev =
      booking.eventId && ObjectId.isValid(booking.eventId)
        ? await eventsCollection.findOne({ _id: new ObjectId(booking.eventId) })
        : null;
    res.status(200).json({
      ...booking,
      _id: booking._id.toString(),
      eventDate: ev?.date || '',
      eventStarts: ev?.starts || '',
      eventVenue: ev?.venue || '',
      eventCity: ev?.city || '',
      posterUrl: ev?.posterUrl || '',
      organizerName: ev?.organizerName || '',
      category: ev?.category || '',
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch booking', error: error.message });
  }
});

app.post('/bookings', myLogger, verifyToken, verifyAttendee, async (req, res) => {
  try {
    const {
      eventId,
      tierId,
      quantity,
      attendeeName,
      attendeeEmail,
    } = req.body;

    if (!eventId || !ObjectId.isValid(eventId)) {
      return res.status(400).json({ message: 'Invalid event ID' });
    }

    const qty = Math.min(6, Math.max(1, Number(quantity) || 1));

    if (attendeeEmail) {
      const alreadyBooked = await bookingsCollection.findOne({
        eventId: String(eventId),
        attendeeEmail: String(attendeeEmail),
        status: { $in: ['Paid', 'Approved', 'Completed'] },
      });
      if (alreadyBooked) {
        return res.status(409).json({
          message: 'You have already purchased a ticket for this event.',
        });
      }
    }

    const eventDoc = await eventsCollection.findOne({ _id: new ObjectId(eventId) });
    if (!eventDoc || eventDoc.status !== 'Live') {
      return res.status(404).json({ message: 'Approved event not found' });
    }

    const tiers = Array.isArray(eventDoc.tiers) ? eventDoc.tiers : [];
    const tierIndex = tiers.findIndex((t) => t.id === tierId) !== -1
      ? tiers.findIndex((t) => t.id === tierId)
      : 0;
    const selectedTier = tiers[tierIndex];

    if (!selectedTier) {
      return res.status(400).json({ message: 'Ticket tier not found' });
    }

    const remaining = (Number(selectedTier.seats) || 0) - (Number(selectedTier.sold) || 0);
    if (qty > remaining) {
      return res.status(400).json({ message: `Only ${remaining} seats left in ${selectedTier.name}` });
    }

    const subtotal = (Number(selectedTier.price) || 0) * qty;
    const serviceFee = Math.round(subtotal * 0.02);
    const total = subtotal + serviceFee;

    const code = `ASH-${Math.floor(10000 + Math.random() * 90000)}`;
    const ticketCode = Math.random().toString(36).substring(2, 7).toUpperCase();
    const paymentId = `pi_${Math.random().toString(36).substring(2, 10)}`;

    const bookingDoc = {
      code,
      ticketCode,
      eventId: eventDoc._id.toString(),
      eventName: eventDoc.name,
      organizerEmail: eventDoc.organizerEmail || '',
      attendeeName: attendeeName || 'Guest Attendee',
      attendeeEmail: attendeeEmail || '',
      tierId: selectedTier.id,
      tierName: selectedTier.name,
      quantity: qty,
      ticketsLabel: `${qty} × ${selectedTier.name}`,
      subtotal,
      serviceFee,
      total,
      status: 'Paid',
      createdAt: new Date(),
    };

    const bookingResult = await bookingsCollection.insertOne(bookingDoc);

    // Increment tier sold count
    tiers[tierIndex].sold = (Number(selectedTier.sold) || 0) + qty;
    const totalSeats = tiers.reduce((sum, t) => sum + (Number(t.seats) || 0), 0);
    const totalSold = tiers.reduce((sum, t) => sum + (Number(t.sold) || 0), 0);
    const nextEventStatus =
      totalSeats > 0 && totalSold >= totalSeats ? 'Sold out' : eventDoc.status;

    await eventsCollection.updateOne(
      { _id: eventDoc._id },
      { $set: { tiers, status: nextEventStatus, updatedAt: new Date() } }
    );

    // Record payment
    await paymentsCollection.insertOne({
      bookingId: bookingResult.insertedId.toString(),
      bookingCode: code,
      paymentId,
      attendeeName: bookingDoc.attendeeName,
      attendeeEmail: bookingDoc.attendeeEmail,
      eventName: eventDoc.name,
      amount: total,
      stripeStatus: 'Succeeded',
      bookingStatus: 'Paid',
      createdAt: new Date(),
    });

    res.status(201).json({ ...bookingDoc, _id: bookingResult.insertedId.toString() });
  } catch (error) {
    res.status(500).json({ message: 'Failed to create booking', error: error.message });
  }
});

app.post('/bookings/stripe-confirm', myLogger, verifyToken, async (req, res) => {
  try {
    const {
      stripeSessionId,
      stripePaymentIntentId,
      eventId,
      tierId,
      quantity,
      attendeeName,
      attendeeEmail,
    } = req.body;

    if (!stripeSessionId) {
      return res.status(400).json({ message: 'stripeSessionId is required' });
    }

    // Deduplicate concurrent requests (e.g. React Strict Mode double-invoke)
    if (inFlightStripeConfirms.has(stripeSessionId)) {
      const result = await inFlightStripeConfirms.get(stripeSessionId);
      return res.status(result.status).json(result.body);
    }

    const confirmPromise = (async () => {
      // Idempotency: return existing booking if already confirmed
      const existingBySession = await bookingsCollection.findOne({ stripeSessionId });
      if (existingBySession) {
        const ev =
          existingBySession.eventId && ObjectId.isValid(existingBySession.eventId)
            ? await eventsCollection.findOne({ _id: new ObjectId(existingBySession.eventId) })
            : null;
        return {
          status: 200,
          body: {
            ...existingBySession,
            _id: existingBySession._id.toString(),
            eventDate: ev?.date || '',
            eventStarts: ev?.starts || '',
            eventVenue: ev?.venue || '',
            eventCity: ev?.city || '',
          },
        };
      }

      if (!eventId || !ObjectId.isValid(eventId)) {
        return { status: 400, body: { message: 'Invalid event ID' } };
      }

      if (attendeeEmail) {
        const alreadyBooked = await bookingsCollection.findOne({
          eventId: String(eventId),
          attendeeEmail: String(attendeeEmail),
          status: { $in: ['Paid', 'Approved', 'Completed'] },
        });
        if (alreadyBooked) {
          return {
            status: 200,
            body: {
              ...alreadyBooked,
              _id: alreadyBooked._id.toString(),
            },
          };
        }
      }

      const qty = Math.min(6, Math.max(1, Number(quantity) || 1));
      const eventDoc = await eventsCollection.findOne({ _id: new ObjectId(eventId) });
      if (!eventDoc) {
        return { status: 404, body: { message: 'Event not found' } };
      }

      const tiers = Array.isArray(eventDoc.tiers) ? eventDoc.tiers : [];
      const foundIndex = tiers.findIndex((t) => t.id === tierId);
      const tierIndex = foundIndex !== -1 ? foundIndex : 0;
      const selectedTier = tiers[tierIndex];

      if (!selectedTier) {
        return { status: 400, body: { message: 'Ticket tier not found' } };
      }

      const subtotal = (Number(selectedTier.price) || 0) * qty;
      const serviceFee = Math.round(subtotal * 0.02);
      const total = subtotal + serviceFee;

      const code = `ASH-${Math.floor(10000 + Math.random() * 90000)}`;
      const ticketCode = Math.random().toString(36).substring(2, 7).toUpperCase();
      const paymentId =
        stripePaymentIntentId || `pi_${Math.random().toString(36).substring(2, 10)}`;

      const bookingDoc = {
        code,
        ticketCode,
        stripeSessionId,
        eventId: eventDoc._id.toString(),
        eventName: eventDoc.name,
        organizerEmail: eventDoc.organizerEmail || '',
        attendeeName: attendeeName || 'Guest Attendee',
        attendeeEmail: attendeeEmail || '',
        tierId: selectedTier.id,
        tierName: selectedTier.name,
        quantity: qty,
        ticketsLabel: `${qty} × ${selectedTier.name}`,
        subtotal,
        serviceFee,
        total,
        status: 'Paid',
        createdAt: new Date(),
      };

      const bookingResult = await bookingsCollection.insertOne(bookingDoc);

      tiers[tierIndex].sold = (Number(selectedTier.sold) || 0) + qty;
      const totalSeats = tiers.reduce((sum, t) => sum + (Number(t.seats) || 0), 0);
      const totalSold = tiers.reduce((sum, t) => sum + (Number(t.sold) || 0), 0);
      const nextEventStatus =
        totalSeats > 0 && totalSold >= totalSeats ? 'Sold out' : eventDoc.status;

      await eventsCollection.updateOne(
        { _id: eventDoc._id },
        { $set: { tiers, status: nextEventStatus, updatedAt: new Date() } }
      );

      await paymentsCollection.insertOne({
        bookingId: bookingResult.insertedId.toString(),
        bookingCode: code,
        paymentId,
        stripeSessionId,
        attendeeName: bookingDoc.attendeeName,
        attendeeEmail: bookingDoc.attendeeEmail,
        eventName: eventDoc.name,
        amount: total,
        stripeStatus: 'Succeeded',
        bookingStatus: 'Paid',
        createdAt: new Date(),
      });

      return {
        status: 201,
        body: {
          ...bookingDoc,
          _id: bookingResult.insertedId.toString(),
          eventDate: eventDoc.date || '',
          eventStarts: eventDoc.starts || '',
          eventVenue: eventDoc.venue || '',
          eventCity: eventDoc.city || '',
        },
      };
    })();

    inFlightStripeConfirms.set(stripeSessionId, confirmPromise);
    try {
      const result = await confirmPromise;
      return res.status(result.status).json(result.body);
    } finally {
      inFlightStripeConfirms.delete(stripeSessionId);
    }
  } catch (error) {
    res.status(500).json({ message: 'Failed to confirm Stripe booking', error: error.message });
  }
});

app.patch('/bookings/:id', myLogger, verifyToken, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid booking ID' });
    }

    const existing = await bookingsCollection.findOne({ _id: new ObjectId(id) });
    if (!existing) {
      return res.status(404).json({ message: 'Booking not found' });
    }

    if (
      req.user?.role === 'attendee' &&
      status === 'Cancelled' &&
      (existing.status === 'Approved' || existing.status === 'Completed')
    ) {
      return res.status(403).json({
        message: 'Approved bookings cannot be cancelled after organizer approval.',
      });
    }

    const updated = await bookingsCollection.findOneAndUpdate(
      { _id: new ObjectId(id) },
      { $set: { status, updatedAt: new Date() } },
      { returnDocument: 'after' }
    );

    await paymentsCollection.updateOne(
      { bookingId: id },
      { $set: { bookingStatus: status } }
    );

    res.status(200).json({ ...updated, _id: updated._id.toString() });
  } catch (error) {
    res.status(500).json({ message: 'Failed to update booking', error: error.message });
  }
});

app.post('/bookings/check-in', myLogger, verifyToken, verifyOrganizer, async (req, res) => {
  try {
    const code = String(req.body.ticketCode || '').trim().toUpperCase();
    if (!code) {
      return res.status(400).json({ message: 'Ticket code is required' });
    }

    const booking = await bookingsCollection.findOne({
      $or: [{ ticketCode: code }, { code }],
    });

    if (!booking) {
      return res.status(404).json({ message: `No active booking found for "${code}"` });
    }

    const updated = await bookingsCollection.findOneAndUpdate(
      { _id: booking._id },
      { $set: { status: 'Completed', updatedAt: new Date() } },
      { returnDocument: 'after' }
    );

    res.status(200).json({ ...updated, _id: updated._id.toString() });
  } catch (error) {
    res.status(500).json({ message: 'Check-in failed', error: error.message });
  }
});

app.get('/payments', myLogger, verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { search, stripeStatus } = req.query;
    const query = {};
    if (stripeStatus && stripeStatus !== 'All payments') {
      query.stripeStatus = stripeStatus;
    }
    if (search) {
      query.$or = [
        { bookingCode: { $regex: search, $options: 'i' } },
        { paymentId: { $regex: search, $options: 'i' } },
        { attendeeName: { $regex: search, $options: 'i' } },
      ];
    }

    const payments = await paymentsCollection.find(query).sort({ createdAt: -1 }).toArray();
    const allPayments = await paymentsCollection.find().toArray();

    const receivedTotal = allPayments
      .filter((p) => p.stripeStatus === 'Succeeded')
      .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    const refundedItems = allPayments.filter((p) => p.stripeStatus === 'Refunded');
    const refundedTotal = refundedItems.reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    const failedCount = allPayments.filter((p) => p.stripeStatus === 'Failed').length;

    res.status(200).json({
      payments: payments.map((p) => ({ ...p, _id: p._id.toString() })),
      stats: {
        receivedTotal,
        receivedCount: allPayments.filter((p) => p.stripeStatus === 'Succeeded').length,
        refundedTotal,
        refundedCount: refundedItems.length,
        failedCount,
      },
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch payments', error: error.message });
  }
});

// ========================
// DASHBOARD OVERVIEW AGGREGATIONS
// ========================
app.get('/admin/overview', myLogger, verifyToken, verifyAdmin, async (req, res) => {
  try {
    const [users, eventDocs, bookings, payments] = await Promise.all([
      userCollection.find().toArray(),
      eventsCollection.find().sort({ createdAt: -1 }).toArray(),
      bookingsCollection.find().toArray(),
      paymentsCollection.find().toArray(),
    ]);

    const events = eventDocs.map(normalizeEvent);
    const reviewEvents = events.filter((e) => e.status === 'In review');

    const paymentsReceived = payments
      .filter((p) => p.stripeStatus === 'Succeeded')
      .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);

    const ticketsSold = events.reduce((sum, e) => sum + e.soldSeats, 0);

    const attendeesCount = users.filter((u) => (u.role || 'attendee').toLowerCase() === 'attendee').length;
    const organizersCount = users.filter((u) => (u.role || '').toLowerCase() === 'organizer').length;
    const adminsCount = users.filter((u) => (u.role || '').toLowerCase() === 'admin').length;

    // Group payments by month (last 6 months)
    const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const monthlyMap = new Map();
    for (const p of payments.filter((item) => item.stripeStatus === 'Succeeded')) {
      const dt = p.createdAt ? new Date(p.createdAt) : new Date();
      const label = monthNames[dt.getMonth()];
      monthlyMap.set(label, (monthlyMap.get(label) || 0) + (Number(p.amount) || 0));
    }
    const monthlyPayments = Array.from(monthlyMap.entries()).map(([month, amount]) => ({
      month,
      amount,
    }));

    // Group tickets sold by category
    const catMap = new Map();
    for (const ev of events) {
      const cat = ev.category || 'Other';
      catMap.set(cat, (catMap.get(cat) || 0) + ev.soldSeats);
    }
    const categoryTickets = Array.from(catMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);

    res.status(200).json({
      stats: {
        paymentsReceived,
        ticketsSold,
        totalEvents: events.length,
        totalUsers: users.length,
        attendeesCount,
        organizersCount,
        adminsCount,
        eventsToReviewCount: reviewEvents.length,
        totalBookings: bookings.length,
      },
      monthlyPayments,
      categoryTickets,
      reviewEvents,
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to load admin overview', error: error.message });
  }
});

app.get('/organizer/overview', myLogger, verifyToken, verifyOrganizer, async (req, res) => {
  try {
    const { organizerEmail } = req.query;
    const eventQuery = organizerEmail ? { organizerEmail } : {};
    const bookingQuery = organizerEmail ? { organizerEmail } : {};

    const [eventDocs, bookings] = await Promise.all([
      eventsCollection.find(eventQuery).sort({ createdAt: -1 }).toArray(),
      bookingsCollection.find(bookingQuery).sort({ createdAt: -1 }).toArray(),
    ]);

    const events = eventDocs.map(normalizeEvent);
    const liveEvents = events.filter((e) => e.status === 'Live' || e.status === 'Sold out');

    const ticketRevenue = bookings
      .filter((b) => b.status !== 'Cancelled')
      .reduce((sum, b) => sum + (Number(b.total) || 0), 0);

    const ticketsSold = events.reduce((sum, e) => sum + e.soldSeats, 0);
    const totalSeats = events.reduce((sum, e) => sum + e.totalSeats, 0);
    const seatsOpen = Math.max(0, totalSeats - ticketsSold);
    const bookingsToApprove = bookings
      .filter((b) => b.status === 'Paid')
      .map((b) => ({ ...b, _id: b._id.toString() }));

    // Daily sales from bookings
    const dayMap = new Map();
    for (const b of bookings) {
      const dt = b.createdAt ? new Date(b.createdAt) : new Date();
      const dayLabel = dt.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
      dayMap.set(dayLabel, (dayMap.get(dayLabel) || 0) + (Number(b.quantity) || 1));
    }
    const dailySales = Array.from(dayMap.entries()).map(([day, count]) => ({ day, count }));

    const seatsByEvent = events.slice(0, 5).map((ev) => ({
      id: ev._id,
      event: ev.name,
      totalSeats: ev.totalSeats,
      soldSeats: ev.soldSeats,
      remainingSeats: ev.remainingSeats,
      status: ev.status,
    }));

    res.status(200).json({
      stats: {
        ticketRevenue,
        liveEventsCount: liveEvents.length,
        ticketsSold,
        seatsOpen,
        totalSeats,
        waitingCount: bookingsToApprove.length,
      },
      dailySales,
      seatsByEvent,
      bookingsToApprove,
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to load organizer overview', error: error.message });
  }
});

app.get('/attendee/overview', myLogger, verifyToken, verifyAttendee, async (req, res) => {
  try {
    const { attendeeEmail } = req.query;
    if (!attendeeEmail) {
      return res.status(200).json({
        stats: {
          upcomingBookingsCount: 0,
          totalTickets: 0,
          totalSpent: 0,
          eventsAttendedCount: 0,
        },
        featuredBooking: null,
        recentBookings: [],
      });
    }

    const bookings = await bookingsCollection
      .find({ attendeeEmail: String(attendeeEmail) })
      .sort({ createdAt: -1 })
      .toArray();

    const eventIds = Array.from(
      new Set(
        bookings
          .map((b) => b.eventId)
          .filter((id) => id && ObjectId.isValid(id))
      )
    ).map((id) => new ObjectId(id));

    const eventDocs = eventIds.length
      ? await eventsCollection.find({ _id: { $in: eventIds } }).toArray()
      : [];
    const eventMap = new Map(eventDocs.map((e) => [e._id.toString(), e]));

    const enriched = bookings.map((b) => {
      const ev = eventMap.get(b.eventId);
      return {
        ...b,
        _id: b._id.toString(),
        eventDate: ev?.date || '',
        eventStarts: ev?.starts || '',
        eventVenue: ev?.venue || '',
        eventCity: ev?.city || '',
        posterUrl: ev?.posterUrl || '',
        organizerName: ev?.organizerName || '',
      };
    });

    const activeBookings = enriched.filter(
      (b) => b.status === 'Paid' || b.status === 'Approved' || b.status === 'Pending'
    );
    const completedBookings = enriched.filter((b) => b.status === 'Completed');
    const paidBookings = enriched.filter(
      (b) => b.status === 'Paid' || b.status === 'Approved' || b.status === 'Completed'
    );

    const totalTickets = activeBookings.reduce(
      (sum, b) => sum + (Number(b.quantity) || 1),
      0
    );
    const totalSpent = paidBookings.reduce(
      (sum, b) => sum + (Number(b.total) || 0),
      0
    );

    const featuredBooking =
      enriched.find((b) => b.status === 'Approved') ||
      enriched.find((b) => b.status === 'Paid') ||
      enriched[0] ||
      null;

    res.status(200).json({
      stats: {
        upcomingBookingsCount: activeBookings.length,
        totalTickets,
        totalSpent,
        eventsAttendedCount: completedBookings.length,
      },
      featuredBooking,
      recentBookings: enriched.slice(0, 5),
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to load attendee overview', error: error.message });
  }
});

// ========================
// PROFILE ENDPOINTS
// ========================
app.get('/profile', myLogger, verifyToken, async (req, res) => {
  try {
    res.status(200).json({
      _id: req.user._id,
      name: req.user.name || '',
      email: req.user.email || '',
      image: req.user.image || '',
      mobile: req.user.mobile || '',
      role: req.user.role || 'attendee',
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to load profile', error: error.message });
  }
});

app.patch('/profile', myLogger, verifyToken, async (req, res) => {
  try {
    const updates = { updatedAt: new Date() };
    if (req.body.name !== undefined) updates.name = String(req.body.name).trim();
    if (req.body.image !== undefined) updates.image = String(req.body.image).trim();
    if (req.body.mobile !== undefined) updates.mobile = String(req.body.mobile).trim();

    const orFilters = [{ email: req.user.email }, { _id: req.user._id }];
    if (ObjectId.isValid(req.user._id)) {
      orFilters.unshift({ _id: new ObjectId(req.user._id) });
    }

    const updated = await userCollection.findOneAndUpdate(
      { $or: orFilters },
      { $set: updates },
      { returnDocument: 'after' }
    );

    if (!updated) {
      return res.status(404).json({ message: 'User not found' });
    }

    res.status(200).json({
      _id: updated._id.toString(),
      name: updated.name || '',
      email: updated.email || '',
      image: updated.image || '',
      mobile: updated.mobile || '',
      role: (updated.role || 'attendee').toLowerCase(),
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to update profile', error: error.message });
  }
});

app.listen(port, () => {
  console.log(`Ashor server listening on port ${port}`);
});

export default app;