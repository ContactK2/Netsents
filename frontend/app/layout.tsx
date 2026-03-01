import type { Metadata } from "next";
import { IBM_Plex_Mono } from "next/font/google";
import "./globals.css";
import Link from "next/link";

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "NETSENTINEL // AGENTIC IDS",
  description: "Real-time network intrusion detection powered by ML + AI agents",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={ibmPlexMono.variable}>
      <body className="font-mono min-h-screen bg-ops-bg text-ops-amber">

        {/* ── Navigation bar ── */}
        <nav className="sticky top-0 z-50 border-b border-ops-border bg-ops-panel/95 backdrop-blur-sm">
          <div className="max-w-[1400px] mx-auto px-4 sm:px-6 lg:px-8">
            <div className="flex items-center justify-between h-11">

              {/* Left: logo + links */}
              <div className="flex items-center gap-8">
                <Link href="/" className="flex items-center gap-2.5 group">
                  <svg
                    className="w-5 h-5 text-ops-amber opacity-75 group-hover:opacity-100 transition-opacity"
                    viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"
                  >
                    <path
                      d="M12 2L3 6V12C3 16.97 7.02 21.61 12 23C16.98 21.61 21 16.97 21 12V6L12 2Z"
                      stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round"
                    />
                    <path
                      d="M8.5 12L11 14.5L15.5 10"
                      stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"
                    />
                  </svg>
                  <span className="text-sm font-bold tracking-[0.22em] uppercase text-glow">
                    NETSENTINEL
                  </span>
                  <span className="animate-blink text-ops-amber/70 -ml-0.5">_</span>
                </Link>

                <div className="flex gap-5">
                  <Link
                    href="/"
                    className="text-[11px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber transition-colors"
                  >
                    / MONITOR
                  </Link>
                  <Link
                    href="/incidents"
                    className="text-[11px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber transition-colors"
                  >
                    / INCIDENTS
                  </Link>
                </div>
              </div>

              {/* Right: system status */}
              <div className="flex items-center gap-5 text-[11px]">
                <span className="hidden sm:block tracking-[0.18em] uppercase text-ops-darker">
                  SYS:ONLINE
                </span>
                <div className="flex items-center gap-1.5">
                  <span className="w-1.5 h-1.5 rounded-full bg-ops-safe animate-pulse" />
                  <span className="tracking-[0.18em] uppercase text-ops-safe text-glow-safe">LIVE</span>
                </div>
              </div>

            </div>
          </div>
        </nav>

        <main className="max-w-[1400px] mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>

      </body>
    </html>
  );
}
