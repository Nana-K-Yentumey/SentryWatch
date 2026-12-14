import { api } from './client';

export const evaluationApi = {
  results: () => api.get('/api/v1/evaluation'),
};
