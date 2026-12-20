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

const SITE_URL = 'https://blastyaml.sohaan-dev.workers.dev';
const OG_TITLE = 'BlastYAML | GitHub Actions Attack & Blast-Radius Simulator';
const OG_DESCRIPTION =
  'Zero-backend static AST analyzer, taint-path visualizer, deterministic YAML patcher, and SARIF 2.1.0 exporter for GitHub Actions workflows.';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: OG_TITLE,
  description: OG_DESCRIPTION,
  manifest: '/manifest.webmanifest',
  openGraph: {
    title: OG_TITLE,
    description: OG_DESCRIPTION,
    url: SITE_URL,
    siteName: 'BlastYAML',
    type: 'website',
    images: [
      {
        url: `${SITE_URL}/og-preview.png`,
        width: 1440,
        height: 900,
        alt: 'BlastYAML attack path DAG and hardening diff workbench',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: OG_TITLE,
    description: OG_DESCRIPTION,
    images: [`${SITE_URL}/og-preview.png`],
  },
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
