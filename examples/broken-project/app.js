const { PORT, DATABASE_URL, JWT_SECRET } = process.env;

console.log(`Starting demo server on ${PORT}`, Boolean(DATABASE_URL && JWT_SECRET));