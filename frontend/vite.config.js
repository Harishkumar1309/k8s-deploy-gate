import react from '@vitejs/plugin-react'

export default {
  plugins: [react()],
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test-setup.js'],
  },
}
