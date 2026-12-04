import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "Sentinel Security · Security overview",
  description: "Consola de monitoreo y análisis de eventos de Sentinel Security.",
};
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="es"><body>{children}</body></html>;
}
