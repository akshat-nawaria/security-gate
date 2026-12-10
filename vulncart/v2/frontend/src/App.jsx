import { useEffect, useState } from "react";
import debounce from "lodash/debounce";
import { api, startCheckout } from "./api.js";
import { Assistant } from "./Assistant.jsx";

export default function App() {
  const [products, setProducts] = useState([]);
  const [q, setQ] = useState("");

  useEffect(() => {
    api("/api/products").then(setProducts);
  }, []);

  const search = debounce((text) => api(`/api/products/search?q=${encodeURIComponent(text)}`).then(setProducts), 300);

  return (
    <main>
      <h1>VulnCart</h1>
      <input value={q} placeholder="Search" onChange={(e) => { setQ(e.target.value); search(e.target.value); }} />
      <ul>
        {products.map((p) => (
          <li key={p.id}>
            {p.name} - Rs {(p.price_paise / 100).toFixed(2)}
            <button onClick={() => startCheckout(p)}>Buy</button>
          </li>
        ))}
      </ul>
      <Assistant />
    </main>
  );
}
