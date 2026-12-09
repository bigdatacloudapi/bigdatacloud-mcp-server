/** One public keyed endpoint, generated from endpoints.json. */

export interface CatalogueParam {
  name: string;
  type: "string" | "integer" | "number" | "boolean";
  required: boolean;
  description: string;
  /** Inclusive maximum, when the docs state one. */
  max?: number;
  /** Inclusive minimum, when the docs state one. */
  min?: number;
  /** Documented values. The server accepts them; unknown values are not rejected here. */
  enumValues?: string[];
}

export interface CatalogueEndpoint {
  id: string;
  path: string;
  group: string;
  canonicalMethod: string;
  title: string;
  summary: string;
  docsUrl: string;
  params: CatalogueParam[];
  /** batchSize and offset are required on the wire. This server sends 10 and 0 when the caller omits them. */
  requiredPaging: boolean;
  includesHazardReport: boolean;
}
