import OpenAI from "openai";

export const openai = new OpenAI({                                              // B6 key shipped to the browser
  apiKey: process.env.NEXT_PUBLIC_OPENAI_KEY,
  dangerouslyAllowBrowser: true,
});
