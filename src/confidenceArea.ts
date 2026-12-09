/** One latitude/longitude point from a confidenceArea array. */
export interface LatLng {
  latitude: number;
  longitude: number;
}

/**
 * Split a confidence area into closed rings.
 * The API concatenates polygons in one array. A ring ends where a point
 * repeats that ring's first point. An unclosed tail is kept so no point is dropped.
 */
export function splitConfidenceArea(points: readonly LatLng[]): LatLng[][] {
  const rings: LatLng[][] = [];
  let current: LatLng[] = [];
  for (const point of points) {
    current.push(point);
    const first = current[0];
    if (
      current.length >= 2 &&
      first &&
      point.latitude === first.latitude &&
      point.longitude === first.longitude
    ) {
      rings.push(current);
      current = [];
    }
  }
  if (current.length > 0) rings.push(current);
  return rings;
}
