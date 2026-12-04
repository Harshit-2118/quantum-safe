import type { Metadata } from "next";
import "./globals.css";
import { Toaster } from "@/components/ui/toaster";

export const metadata: Metadata = {
  title: "QuantumSafe Scanner — PQC Risk Scanner & Migration Advisor",
  description: "Scan source code and configuration files for weak cryptographic algorithms and get quantum-safe migration recommendations based on NIST standards.",
  keywords: ["quantum", "cryptography", "post-quantum", "NIST", "security", "scanner", "PQC", "Kyber", "Dilithium", "ML-KEM"],
  authors: [{ name: "QuantumSafe Team" }],
  openGraph: {
    title: "QuantumSafe Scanner",
    description: "Detect weak cryptography and get quantum-safe migration guidance",
    siteName: "QuantumSafe Scanner",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "QuantumSafe Scanner",
    description: "Detect weak cryptography and get quantum-safe migration guidance",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="antialiased bg-background text-foreground">
        {children}
        <Toaster />
      </body>
    </html>
  );
}
