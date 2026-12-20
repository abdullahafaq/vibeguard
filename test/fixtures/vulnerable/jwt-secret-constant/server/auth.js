// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import jwt from "jsonwebtoken";

const TOKEN_SIGNER = "tutorial-signing-phrase";

export const issue = (user) => jwt.sign({ sub: user.id }, TOKEN_SIGNER);
