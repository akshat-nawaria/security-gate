const API = import.meta.env.VITE_API_URL;

export async function api(path, options = {}) {
  const res = await fetch(API + path, { credentials: "include", ...options });
  return res.json();
}

export function startCheckout(product) {
  // the server creates the Razorpay order with its own secret; the browser only gets the order id
  return api("/api/checkout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ product_id: product.id }),
  });
}
