import { createRoot } from "react-dom/client";
import { desktopRole } from "./bridge";
import { Vault } from "./vault";
import { Custody } from "./custody";
import "./style.css";

const custody = desktopRole() === "custody";
createRoot(document.getElementById("root")!).render(custody ? <Custody /> : <Vault />);
