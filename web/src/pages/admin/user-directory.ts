import { queryOptions } from '@tanstack/react-query';

import { apiGet } from '@/lib/api';
import { queryKeys } from '@/lib/query-keys';

export type User = {
  userId: string;
  username: string;
  displayName: string;
  role: 'admin' | 'user';
  status: 'active' | 'disabled';
  proxyUsername: string;
};
export type Users = { users: User[] };

export const usersPath = '/api/admin/users';
export const adminUsersQuery = queryOptions({
  queryKey: queryKeys.adminUsers,
  queryFn: ({ signal }) => apiGet<Users>(usersPath, signal),
});
