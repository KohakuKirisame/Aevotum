import { createRoot } from "react-dom/client";
import { Vault } from "./vault";
import { Custody } from "./custody";
import "./style.css";

createRoot(document.getElementById("root")!).render(new URL(location.href).searchParams.get("workspace")==="custody" ? <Custody/> : <Vault />);
