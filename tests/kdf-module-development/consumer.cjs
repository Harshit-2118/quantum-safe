// SPDX-License-Identifier: MIT
const { scryptSync } = require("node:crypto");
const options = require("./settings.cjs");
module.exports = function derive(password, salt) {
  return scryptSync(password, salt, 32, options);
};
