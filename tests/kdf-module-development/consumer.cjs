// SPDX-License-Identifier: MIT
const { scryptSync } = require("node:crypto");
const options = require("./settings.cjs");
module.exports = function derive(password, salt) {
  return scryptSync(password, salt, 32, options);
};

const { make: build } = require("./factory.cjs");
module.exports.fromFactory = function fromFactory(password, salt) {
  const settings = build(14);
  return scryptSync(password, salt, 32, settings);
};
