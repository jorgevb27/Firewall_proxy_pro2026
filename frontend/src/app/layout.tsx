import "./globals.css";

export const metadata = {
  title: "Sistema PRO",
  description: "Network Security & Management",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es">
      <body>{children}</body>
    </html>
  );
}
