/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        sentinel: {
          50: "#f0f7ff",
          100: "#dbecfe",
          500: "#2563eb",
          600: "#1d4ed8",
          700: "#1e40af",
          900: "#0c1e4a",
        },
        severity: {
          critical: "#b91c1c",
          high: "#dc2626",
          medium: "#f59e0b",
          low: "#16a34a",
          info: "#6b7280",
        },
      },
    },
  },
  plugins: [],
};
