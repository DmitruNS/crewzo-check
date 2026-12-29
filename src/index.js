// crewzo-check Worker entry. The logic lives in check.js so tests can import it.
import { handle } from './check.js';

export default {
  fetch(request, env, ctx) {
    return handle(request, env, ctx);
  },
};
