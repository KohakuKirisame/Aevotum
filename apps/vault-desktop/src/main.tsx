import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Vault } from "./vault";
import { Custody } from "./custody";
import "./style.css";

const custody = getCurrentWindow().label === "custody";
if (custody) document.title = "Aevotum Vault · Signing and recovery";
createRoot(document.getElementById("root")!).render(custody ? <Custody /> : <Vault />);
