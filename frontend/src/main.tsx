import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/layout.css";
import "./styles/components.css";

import { render } from "preact";
import { App } from "./app";
import { applyTheme, readStoredTheme } from "./lib/theme";

applyTheme(readStoredTheme());

const root = document.getElementById("app");
if (root) {
  render(<App />, root);
}
