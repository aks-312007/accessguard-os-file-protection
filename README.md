# AccessGuard OS — File Protection & Access Control Simulation

Interactive step-by-step Operating System File Protection and Access Control simulation built for **OSPP Lab ESA**.

- **Student:** Akshay Kanhayya Kulkarni
- **SRN:** `02FE26BCS422`
- **Topic:** File Protection and Access Control (POSIX & ACL)

## Features
- Opens directly into the simulation (no login or sign-in).
- **Access Request Builder** with user name, file name, permission (`R` Read / `W` Write / `X` Execute), and **POSIX** vs **ACL + POSIX** model switch.
- **Animated 6-Step OS Access Check Pipeline:** Request Received → User Lookup → File & Inode Lookup → Identity Match → Permission Check → Final Decision.
- **Permission Bit Inspector** highlighting matched Owner / Group / Others triplet and exact tested bit in real time.
- **Add User / Add File** with live octal (`chmod`) calculation and optional ACL rules.
- **Protection Matrix** with live one-click `R / W / X` permission toggling.
- **Audit Log** with All / Allowed / Denied filters, **Step-by-step** manual viva mode, **Speed** controls, **Simple English Guide**, and **Reset**.

## Files
- `index.html` — Semantic layout & UI structure
- `styles.css` — Light-studio design system & smooth animations
- `app.js` — POSIX + ACL access control engine & step-by-step visualizer
