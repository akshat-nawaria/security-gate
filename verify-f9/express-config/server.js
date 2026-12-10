const express = require('express');
const cors = require('cors');
const errorhandler = require('errorhandler');
const serveIndex = require('serve-index');

const app = express();
app.set('view engine', 'ejs');
app.use(cors({ origin: true, credentials: true }));
app.use(express.static(__dirname));
app.use('/backups', serveIndex('backups'));
app.use(require('./routes/health'));

app.get('/', (req, res) => res.render('home'));

app.use((err, req, res, next) => {
  res.status(500).json({ message: err.message, stack: err.stack });
});
app.use(errorhandler());

app.listen(3000);
