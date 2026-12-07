import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Vault } from "./vault";
import { Custody } from "./custody";
import "./style.css";

createRoot(document.getElementById("root")!).render(getCurrentWindow().label==="custody" ? <Custody/> : <Vault />);
