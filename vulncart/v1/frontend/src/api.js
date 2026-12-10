const API = import.meta.env.VITE_API_URL;

export async function api(path, options = {}) {
  const res = await fetch(API + path, { credentials: "include", ...options });
  return res.json();
}

export function startCheckout(product) {
  // the AI builder put the secret here "so checkout works without a backend call"
  const auth = btoa(`${import.meta.env.VITE_RAZORPAY_KEY_ID}:${import.meta.env.VITE_RAZORPAY_KEY_SECRET}`);
  return fetch("https://api.razorpay.com/v1/orders", {
    method: "POST",
    headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
    body: JSON.stringify({ amount: product.price_paise, currency: "INR" }),
  });
}
