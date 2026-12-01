import inputs from "./memory-relations.json" with { type: "json" };

export const memoryRelationOperands = inputs.map(({ label, value, number, date }) => ({
  label,
  value: number !== undefined ? Number(number) : date !== undefined ? new Date(date) : value,
}));

export const memoryRelationOperators = ["lt", "lte", "gt", "gte"] as const;
export const memoryRelationError = "Cannot convert object to primitive value";
