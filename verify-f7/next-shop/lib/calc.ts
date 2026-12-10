import { z } from "zod";
export const calcSchema = z.object({ a: z.number(), b: z.number(), op: z.enum(["+", "-", "*"]) });
