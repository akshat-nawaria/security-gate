export default function RootLayout({ children }: { children: React.ReactNode }) {
  const themeScript = "document.documentElement.classList.add(localStorage.theme || 'light')";
  return (
    <html lang="en">
      <head><script dangerouslySetInnerHTML={{ __html: themeScript }} /></head>
      <body>{children}</body>
    </html>
  );
}
