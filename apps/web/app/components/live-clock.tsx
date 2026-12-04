"use client";

import { useEffect, useState } from "react";

export function LiveClock() {
  const [value, setValue] = useState("");
  useEffect(() => {
    const update = () => setValue(new Intl.DateTimeFormat("es-MX", {
      dateStyle: "medium", timeStyle: "short", timeZone: "America/Mexico_City",
    }).format(new Date()));
    update();
    const timer = window.setInterval(update, 30_000);
    return () => window.clearInterval(timer);
  }, []);
  return <time className="live-clock">{value || "—"}</time>;
}
