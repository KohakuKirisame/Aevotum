import { defineConfig } from "vite";
export default defineConfig({
    build: {
        license: { fileName: "frontend-licenses.txt" },
        assetsInlineLimit: 0,
        target: "es2022",
    },
});
