import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import './globals.css';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'BlastYAML | GitHub Actions Attack & Blast-Radius Simulator',
  description:
    'Zero-backend static AST analyzer, taint-path visualizer, deterministic YAML patcher, and SARIF 2.1.0 exporter for GitHub Actions workflows.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} dark h-full antialiased`}
    >
      <body className="min-h-full bg-[#09090b] font-sans text-zinc-100 selection:bg-red-500/30 selection:text-zinc-100">
        {children}
      </body>
    </html>
  );
}
