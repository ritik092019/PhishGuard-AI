// server/controllers/phoneLookupController.js
const axios = require("axios");

async function phoneLookupController(req, res) {
  const { phone } = req.body;

  if (!phone) {
    return res.status(400).json({ classification: "ERROR", explanation: "Phone number required" });
  }

  try {
    // Example using NumVerify API — replace with your own API key
    const apiKey = process.env.NUMVERIFY_API_KEY;
    const response = await axios.get(`http://apilayer.net/api/validate?access_key=${apiKey}&number=${phone}`);

    if (!response.data.valid) {
      return res.json({
        classification: "SUSPICIOUS",
        explanation: "Invalid or unregistered phone number."
      });
    }

    res.json({
      classification: "CLEAN",
      explanation: `Carrier: ${response.data.carrier}, Location: ${response.data.location}, Line Type: ${response.data.line_type}`
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ classification: "ERROR", explanation: "Phone lookup failed." });
  }
}

module.exports = { phoneLookupController };
