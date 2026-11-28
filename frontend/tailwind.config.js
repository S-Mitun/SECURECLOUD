/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#070a12',
          card: '#0f172a',
          border: '#1e293b',
          primary: '#0284c7',
          accent: '#38bdf8'
        }
      }
    }
  },
  plugins: []
};
