const crypto = require('crypto');
const multer = require('multer');

const storage = multer.diskStorage({
  destination: '/var/data/private-uploads',
  filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + '.bin'),
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/png', 'image/jpeg'];
    cb(null, allowed.includes(file.mimetype));
  },
});

module.exports = { upload };
