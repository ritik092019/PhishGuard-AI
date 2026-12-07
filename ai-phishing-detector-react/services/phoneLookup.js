// server/routes/phoneLookup.js
const express = require("express");
const router = express.Router();
const { phoneLookupController } = require("../controllers/phoneLookupController");

router.post("/", phoneLookupController);

module.exports = router;
