const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String, password: String, role: String }));
const Product = mongoose.model('Product', new mongoose.Schema({ name: String, price: Number }));
module.exports = { User, Product };
