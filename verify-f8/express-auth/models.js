const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String, passwordHash: String }));
const Admin = mongoose.model('Admin', new mongoose.Schema({ email: String, password: String }));
module.exports = { User, Admin };
