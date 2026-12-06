import {defineCollection} from 'astro:content';
import {docsLoader} from '@astrojs/starlight/loaders';
import {docsSchema} from '@astrojs/starlight/schema';
import {z} from 'astro/zod';

export const collections = {
  docs: defineCollection({loader: docsLoader(), schema: docsSchema({
    extend: z.object({source: z.string().optional(), sourceUrl: z.string().optional(),
      researchSource: z.string().optional(), generated: z.boolean().optional()}),
  })}),
};
