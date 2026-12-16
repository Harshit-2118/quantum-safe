// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {options,make} from "./config";
import {derive} from "./helper";
// Source-only callers; scanner tests never execute targets.
derive("fixture-password","fixture-salt",options);
derive("fixture-password","fixture-salt",make());
