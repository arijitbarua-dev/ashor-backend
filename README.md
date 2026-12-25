# ⚙️ Ashor Backend – Powering Seamless Event Management

---

## 📖 About The Project

**Ashor Backend** is the server-side application powering Ashor, a role-based event discovery and management platform.

It provides RESTful APIs to handle the application's core operations, including user authentication, authorization, event creation and management, ticket bookings, payment records, and administrative activities.

Built with Node.js and Express.js, the backend communicates with MongoDB to store and manage application data while implementing JWT-based authentication and role-based access control to protect restricted resources.

It serves as the central data and business-logic layer connecting Ashor's frontend with its database and application services.

## 🎯 Key Features

### 1. 🔐 Authentication & Role-Based Authorization
- JWT-based authentication and token verification.
- Integration with Better Auth session data.
- Role-based access control for Admins, Organizers, and Attendees.
- Protected API endpoints using authentication middleware.
- Account status verification and blocked-user restrictions.

### 2. 🎪 Event Management APIs
- Create, retrieve, update, and delete events.
- Manage event information, categories, venues, and schedules.
- Support multiple ticket tiers and pricing structures.
- Filter and search events by category, city, status, and other criteria.
- Track available seats, sold tickets, and event status.

### 3. 🎟️ Booking & Ticket Management
- Create and manage event bookings.
- Support multiple ticket tiers and ticket quantities.
- Generate unique booking and ticket codes.
- Track booking status and attendee information.
- Prevent duplicate bookings for the same event.
- Support booking cancellation and status updates.

### 4. 💳 Payment Processing & Records
- Handle payment confirmation workflows.
- Integrate with Stripe payment session information.
- Store payment and transaction-related records.
- Track successful, refunded, and failed payment statuses.
- Maintain booking and payment status consistency.

### 5. 📊 Administrative & Event Operations
- Admin-only user management APIs.
- Manage user roles and account statuses.
- Retrieve event, booking, and payment statistics.
- Provide dashboard overview and reporting data.
- Organizer ticket check-in using booking or ticket codes.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| **Node.js** | JavaScript runtime environment |
| **Express.js 5** | REST API development and routing |
| **MongoDB** | NoSQL database |
| **MongoDB Node.js Driver** | Database connectivity and queries |
| **JavaScript (ES Modules)** | Backend application development |
| **JWT / Node.js Crypto** | Token generation and verification |
| **Better Auth Integration** | Session-based authentication integration |
| **CORS** | Cross-origin resource sharing |
| **dotenv** | Environment variable management |

## 🏗️ Architecture Overview

Ashor Backend follows a RESTful API architecture.

```text
          Ashor Frontend
          (Next.js / React)
                 |
                 | HTTP Requests
                 | JSON Responses
                 |
          Express.js Server
                 |
        Authentication Middleware
                 |
        Role-Based Authorization
                 |
       +---------+----------+
       |         |          |
     Events   Bookings    Payments
       |         |          |
       +---------+----------+
                 |
             MongoDB
                 |
       Application Data
```

## ⚙️ Installation & Setup

Follow these steps to run the backend locally.

**1. Clone the repository**

```bash
git clone https://github.com/arijitbarua-dev/ashor-backend.git
```

**2. Navigate to the project directory**

```bash
cd ashor-backend
```

**3. Install dependencies**

```bash
npm install
```

**4. Configure environment variables**

Create a `.env` file in the root directory.

```env
PORT=5000
MONGODB_URL=your_mongodb_connection_string
JWT_SECRET=your_secure_jwt_secret
BETTER_AUTH_SECRET=your_better_auth_secret
```

Make sure to use the appropriate secrets and database credentials for your environment.

**5. Start the backend server**

```bash
node index.js
```

The server will run on:

```text
http://localhost:5000
```

**6. Verify the server**

Open the following URL in your browser:

```text
http://localhost:5000
```

You should receive:

```text
Hello World!
```

## 🔗 Related Project

**Frontend Repository:** [Ashor](https://github.com/arijitbarua-dev/Ashor)

**Backend Repository:** [Ashor Backend](https://github.com/arijitbarua-dev/ashor-backend)

---

<p align="center">
  <b>Ashor Backend – Powering Every Event, One API at a Time.</b>
  <br />
  Built with ❤️ using Node.js and Express.js.
</p>
