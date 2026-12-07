import axios from 'axios';

const API_KEY = 'YOUR_API_KEY'; // Replace with your number lookup API key
const API_URL = 'https://api.apilayer.com/number_verification/validate';

export async function lookupPhoneNumber(phoneNumber: string) {
  try {
    const response = await axios.get(`${API_URL}?number=${phoneNumber}`, {
      headers: {
        apikey: API_KEY
      }
    });
    return response.data; // Will contain carrier, location, line type, etc.
  } catch (error) {
    console.error("Phone lookup failed", error);
    return { error: true, message: "Phone lookup failed" };
  }
}
